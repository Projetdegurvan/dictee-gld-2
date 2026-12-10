-- Seconde chance : l'enseignant fait refaire à un élève, dans l'ordre, les dictées de son niveau où il avait fait des erreurs
alter table app.accounts add column if not exists second_since timestamptz;

-- Dictées concernées : dernière tentative avant l'activation avec au moins une erreur, au niveau actuel
create or replace function app.second_list(me text, since timestamptz)
returns table(did uuid, first_at timestamptz, redone boolean)
language sql stable security definer set search_path = app, pg_temp as $$
  with acc as (select level from app.accounts where id = me),
  lastr as (
    select distinct on (r.dictation_id) r.dictation_id, r.err
      from app.results r
     where r.account_id = me and r.created_at < since and r.dictation_id is not null
     order by r.dictation_id, r.created_at desc),
  firsts as (select dictation_id, min(created_at) f from app.results where account_id = me group by 1)
  select l.dictation_id, f.f,
         exists (select 1 from app.results r2 where r2.account_id = me and r2.dictation_id = l.dictation_id and r2.created_at >= since)
    from lastr l join firsts f using (dictation_id) join app.dictations d on d.id = l.dictation_id, acc
   where l.err > 0 and d.level = acc.level
   order by f.f
$$;
revoke all on function app.second_list(text, timestamptz) from public, anon, authenticated;

create or replace function public.set_second_chance(tok uuid, uid text, on_ boolean) returns int
language plpgsql security definer set search_path = app, pg_temp as $$
declare n int;
begin
  perform app.who(tok, 'enseignant');
  if not on_ then update app.accounts set second_since = null where id = uid and role = 'eleve'; return 0; end if;
  select count(*) into n from app.second_list(uid, now());
  if n = 0 then raise exception 'rien_a_refaire'; end if;
  update app.accounts set second_since = now() where id = uid and role = 'eleve';
  return n;
end $$;
revoke execute on function public.set_second_chance(uuid, text, boolean) from public, authenticated;
grant execute on function public.set_second_chance(uuid, text, boolean) to anon;

create or replace function public.submit_result(tok uuid, did uuid, score int, err int, cats jsonb, miss text[], ans text default null) returns uuid
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); t text; rid uuid; since timestamptz;
begin
  select title into t from app.dictations where id = did;
  if t is null then raise exception 'dictee_inconnue'; end if;
  select second_since into since from app.accounts where id = me;
  -- Une dictée ne se fait qu'une seule fois, sauf pendant une seconde chance
  if exists (select 1 from app.results where account_id = me and dictation_id = did)
     and not exists (select 1 from app.second_list(me, since) s where s.did = submit_result.did and not s.redone) then
    raise exception 'deja_faite';
  end if;
  insert into app.results(account_id, dictation_id, dictation_title, score, err, cats, miss, ans)
    values (me, did, t, greatest(0, least(100, score)), greatest(0, err), coalesce(cats, '{}'), coalesce(miss[1:60], '{}'), left(ans, 3000))
    returning id into rid;
  if since is not null and not exists (select 1 from app.second_list(me, since) s where not s.redone) then
    update app.accounts set second_since = null where id = me;
  end if;
  if err = 0 and app.perfect_count(me) >= 5 then
    update app.accounts set level = level + 1, level_since = now(), second_since = null where id = me and level < 6;
  end if;
  return rid;
end $$;

create or replace function public.student_home(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); lv int; since timestamptz;
begin
  select level, second_since into lv, since from app.accounts where id = me;
  return jsonb_build_object(
    'id', me, 'level', lv, 'perfect', app.perfect_count(me), 'goal', 5,
    'second', case when since is null then null else
       (select coalesce(jsonb_agg(jsonb_build_object('d', s.did, 'done', s.redone) order by s.first_at), '[]') from app.second_list(me, since) s) end,
    'dictations', coalesce((select jsonb_agg(jsonb_build_object('id', id, 't', title, 'x', body, 'h', hints) order by created_at)
                   from app.dictations where level = lv), '[]'),
    'results', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'd', dictation_id, 'score', score, 'date', created_at,
                   'err', err, 'ex', ex, 'ans', ans) order by created_at)
                   from app.results where account_id = me), '[]'));
end $$;

create or replace function public.teacher_data(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  return jsonb_build_object(
    'accounts', (select jsonb_agg(jsonb_build_object('id', a.id, 'level', a.level, 'pwd', a.pwd_hash is not null, 'perfect', app.perfect_count(a.id),
                   'second', case when a.second_since is null then null else
                     (select jsonb_build_object('n', count(*), 'done', count(*) filter (where s.redone)) from app.second_list(a.id, a.second_since) s) end) order by a.id)
                 from app.accounts a where a.role = 'eleve'),
    'dictations', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'lv', level, 't', title, 'x', body, 'h', hints) order by level, created_at)
                 from app.dictations), '[]'),
    'results', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'a', account_id, 'd', dictation_id, 't', dictation_title,
                 'date', created_at, 'score', score, 'err', err, 'cats', cats, 'miss', miss, 'ex', ex) order by created_at)
                 from app.results), '[]'));
end $$;

-- Seules les dictées réussies du premier coup comptent pour le passage de niveau (pas celles de la seconde chance)
create or replace function app.perfect_count(me text) returns int
language sql stable security definer set search_path = app, pg_temp as $$
  select count(distinct r.dictation_id)::int
    from app.results r join app.dictations d on d.id = r.dictation_id join app.accounts a on a.id = r.account_id
   where r.account_id = me and r.err = 0 and d.level = a.level and r.created_at >= a.level_since
     and not exists (select 1 from app.results r0
                      where r0.account_id = me and r0.dictation_id = r.dictation_id and r0.created_at < r.created_at)
$$;
revoke all on function app.perfect_count(text) from public, anon, authenticated;

-- Seconde chance pour toute la classe : chaque élève qui a des dictées ratées à son niveau (et pas déjà de seconde chance en cours)
create or replace function public.set_second_chance_all(tok uuid) returns int
language plpgsql security definer set search_path = app, pg_temp as $$
declare n int;
begin
  perform app.who(tok, 'enseignant');
  update app.accounts a set second_since = now()
   where a.role = 'eleve' and a.second_since is null
     and exists (select 1 from app.second_list(a.id, now()));
  get diagnostics n = row_count;
  return n;
end $$;
revoke execute on function public.set_second_chance_all(uuid) from public, authenticated;
grant execute on function public.set_second_chance_all(uuid) to anon;

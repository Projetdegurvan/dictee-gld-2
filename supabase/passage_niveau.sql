-- Passage automatique : 5 dictées différentes réussies sans erreur au niveau actuel
alter table app.accounts add column if not exists level_since timestamptz not null default now();

create or replace function app.perfect_count(me text) returns int
language sql stable security definer set search_path = app, pg_temp as $$
  select count(distinct r.dictation_id)::int
    from app.results r join app.dictations d on d.id = r.dictation_id join app.accounts a on a.id = r.account_id
   where r.account_id = me and r.err = 0 and d.level = a.level and r.created_at >= a.level_since
$$;
revoke all on function app.perfect_count(text) from public, anon, authenticated;

create or replace function public.submit_result(tok uuid, did uuid, score int, err int, cats jsonb, miss text[]) returns uuid
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); t text; rid uuid;
begin
  select title into t from app.dictations where id = did;
  if t is null then raise exception 'dictee_inconnue'; end if;
  insert into app.results(account_id, dictation_id, dictation_title, score, err, cats, miss)
    values (me, did, t, greatest(0, least(100, score)), greatest(0, err), coalesce(cats, '{}'), coalesce(miss[1:60], '{}'))
    returning id into rid;
  if err = 0 and app.perfect_count(me) >= 5 then
    update app.accounts set level = level + 1, level_since = now() where id = me and level < 6;
  end if;
  return rid;
end $$;

create or replace function public.set_level(tok uuid, uid text, lv int) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  update app.accounts set level = lv, level_since = now() where id = uid and role = 'eleve' and level <> lv;
end $$;

create or replace function public.student_home(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); lv int;
begin
  select level into lv from app.accounts where id = me;
  return jsonb_build_object(
    'id', me, 'level', lv, 'perfect', app.perfect_count(me), 'goal', 5,
    'dictations', coalesce((select jsonb_agg(jsonb_build_object('id', id, 't', title, 'x', body, 'h', hints) order by created_at)
                   from app.dictations where level = lv), '[]'),
    'results', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'd', dictation_id, 'score', score, 'date', created_at) order by created_at)
                   from app.results where account_id = me), '[]'));
end $$;

create or replace function public.teacher_data(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  return jsonb_build_object(
    'accounts', (select jsonb_agg(jsonb_build_object('id', id, 'level', level, 'pwd', pwd_hash is not null, 'perfect', app.perfect_count(id)) order by id)
                 from app.accounts where role = 'eleve'),
    'dictations', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'lv', level, 't', title, 'x', body, 'h', hints) order by level, created_at)
                 from app.dictations), '[]'),
    'results', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'a', account_id, 'd', dictation_id, 't', dictation_title,
                 'date', created_at, 'score', score, 'err', err, 'cats', cats, 'miss', miss, 'ex', ex) order by created_at)
                 from app.results), '[]'));
end $$;

-- Remédiation obligatoire : la réponse de l'élève est gardée pour pouvoir reprendre l'exercice
alter table app.results add column if not exists ans text;

drop function if exists public.submit_result(uuid, uuid, int, int, jsonb, text[]);
create or replace function public.submit_result(tok uuid, did uuid, score int, err int, cats jsonb, miss text[], ans text default null) returns uuid
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); t text; rid uuid;
begin
  select title into t from app.dictations where id = did;
  if t is null then raise exception 'dictee_inconnue'; end if;
  -- Une dictée ne se fait qu'une seule fois
  if exists (select 1 from app.results where account_id = me and dictation_id = did) then raise exception 'deja_faite'; end if;
  insert into app.results(account_id, dictation_id, dictation_title, score, err, cats, miss, ans)
    values (me, did, t, greatest(0, least(100, score)), greatest(0, err), coalesce(cats, '{}'), coalesce(miss[1:60], '{}'), left(ans, 3000))
    returning id into rid;
  if err = 0 and app.perfect_count(me) >= 5 then
    update app.accounts set level = level + 1, level_since = now() where id = me and level < 6;
  end if;
  return rid;
end $$;
revoke execute on function public.submit_result(uuid, uuid, int, int, jsonb, text[], text) from public, authenticated;
grant execute on function public.submit_result(uuid, uuid, int, int, jsonb, text[], text) to anon;

-- Chaque essai est compté ; on garde le dernier score de l'exercice
create or replace function public.save_exercise(tok uuid, rid uuid, cat text, ok int, total int) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); n int;
begin
  if total not between 1 and 10 or ok not between 0 and total then raise exception 'valeurs_invalides'; end if;
  select coalesce(max((e->>'tries')::int), 0) into n from app.results r, jsonb_array_elements(r.ex) e
   where r.id = rid and r.account_id = me and e->>'cat' = cat;
  update app.results
     set ex = (select coalesce(jsonb_agg(e), '[]') from jsonb_array_elements(ex) e where e->>'cat' <> cat)
              || jsonb_build_array(jsonb_build_object('cat', left(cat, 20), 'ok', ok, 'total', total, 'tries', n + 1))
   where id = rid and account_id = me;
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
    'results', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'd', dictation_id, 'score', score, 'date', created_at,
                   'err', err, 'ex', ex, 'ans', ans) order by created_at)
                   from app.results where account_id = me), '[]'));
end $$;

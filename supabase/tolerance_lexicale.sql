-- Passage de niveau : une seule erreur d'orthographe lexicale est tolérée par dictée.
-- Une dictée compte comme réussie si elle n'a aucune erreur, ou une seule erreur et que c'est une erreur lexicale ("lex").
-- (L'élève copie toujours ce mot 5 fois avant de continuer.)
-- À exécuter après niveau0.sql.

create or replace function app.reussie(err int, cats jsonb) returns boolean
language sql immutable set search_path = app, pg_temp as $$
  select err = 0 or (err = 1 and coalesce((cats->>'lex')::int, 0) = 1)
$$;
revoke all on function app.reussie(int, jsonb) from public, anon, authenticated;

create or replace function app.perfect_count(me text) returns int
language sql stable security definer set search_path = app, pg_temp as $$
  select count(distinct r.dictation_id)::int
    from app.results r join app.dictations d on d.id = r.dictation_id join app.accounts a on a.id = r.account_id
   where r.account_id = me and app.reussie(r.err, r.cats) and d.level = a.level and r.created_at >= a.level_since
     and not exists (select 1 from app.results r0
                      where r0.account_id = me and r0.dictation_id = r.dictation_id and r0.created_at < r.created_at)
$$;
revoke all on function app.perfect_count(text) from public, anon, authenticated;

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
  if app.reussie(err, cats) and app.perfect_count(me) >= 5 then
    update app.accounts set level = level + 1, level_since = now(), second_since = null where id = me and level between 1 and 5; -- le niveau 0 est choisi par l'enseignant : pas de passage automatique
  end if;
  return rid;
end $$;

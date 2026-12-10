-- Niveau 0 : un seul groupe nominal, mots très simples (68 dictées, mêmes thèmes)
begin;
do $$ declare c record; begin
  for c in select conrelid::regclass t, conname from pg_constraint where contype='c' and conrelid in ('app.accounts'::regclass,'app.dictations'::regclass) and pg_get_constraintdef(oid) like '%level%' loop
    execute format('alter table %s drop constraint %I', c.t, c.conname);
  end loop;
end $$;
alter table app.accounts add constraint accounts_level_check check (level between 0 and 6);
alter table app.dictations add constraint dictations_level_check check (level between 0 and 6);
insert into app.dictations(level,title,body,hints,created_at)
select 0, d.title, v.body, '{}', d.created_at from (values ('Histoire : les Gaulois','un petit village'),('Histoire : Alésia','un mur'),('Histoire : la Gaule romaine','une route'),('Histoire : Clovis','un roi'),('Histoire : Charlemagne','une école'),('Histoire : les châteaux forts','une tour'),('Histoire : les chevaliers','un cheval'),('Histoire : les cathédrales','une porte'),('Histoire : Jeanne d’Arc','un mouton'),('Histoire : la Renaissance','une robe'),('Géographie : les fleuves','un bateau'),('Géographie : les montagnes','la neige'),('Géographie : le littoral','la plage'),('Géographie : Paris','le métro'),('Géographie : la ville','une rue'),('Géographie : la campagne','une vache'),('Géographie : les transports','un train'),('Géographie : l’outre-mer','une île'),('Sciences : les états de l’eau','la glace'),('Sciences : le cycle de l’eau','la pluie'),('Sciences : le système solaire','une planète'),('Sciences : la Lune','la lune'),('Sciences : le corps humain','la tête'),('Sciences : l’alimentation','une pomme'),('Sciences : les plantes','une graine'),('Sciences : les chaînes alimentaires','un lapin'),('Sciences : la faune de la forêt','une biche'),('Sciences : les arbres','un arbre'),('Sciences : la classification des animaux','un animal'),('Sciences : la naissance des animaux','un poussin'),('Sciences : les abeilles et les fleurs','le miel'),('Sciences : la mare, un milieu de vie','la mare'),('Sciences : les animaux en hiver','un ours'),('Sciences : le cerveau','une idée'),('Sciences : les cinq sens','la main'),('Sciences : grandir','un bébé'),('Sciences : le sommeil','un lit'),('Sciences : les robots et la programmation','un robot'),('Peintres : Léonard de Vinci','un dessin'),('Peintres : Claude Monet','une fleur'),('Peintres : Vincent Van Gogh','un tournesol'),('Peintres : Pablo Picasso','une forme'),('Peintres : Henri Matisse','le papier'),('Arts : la grotte de Lascaux','une grotte'),('Peintres : Paul Cézanne','la montagne'),('Arts : le musée du Louvre','un musée'),('Compositeurs : Mozart','le piano'),('Compositeurs : Vivaldi','un violon'),('Compositeurs : Beethoven','la musique'),('Compositeurs : Bach','une note'),('Compositeurs : Saint-Saëns','un lion'),('Compositeurs : Prokofiev','un loup'),('Compositeurs : Debussy','la mer'),('Musique : l’orchestre','une flûte'),('Littérature : La Fontaine','une fable'),('Littérature : Charles Perrault','une fée'),('Littérature : Jules Verne','un voyage'),('Littérature : la bibliothèque','un livre'),('EMC : les symboles de la République','un drapeau'),('Sport : les Jeux olympiques','un sport'),('EMC : le recyclage','un carton'),('EMC : les droits de l’enfant','un enfant'),('EMC : la laïcité','la loi'),('EMC : l’égalité filles-garçons','une fille'),('EMC : le harcèlement','un ami'),('EMC : les élections','un vote'),('Sport : le handisport','une course'),('Sport : le Tour de France','un vélo')) v(title,body)
join app.dictations d on d.level=1 and d.title=v.title;
commit;

-- Changer le niveau d'un élève (0 à 6) remet à zéro son compteur de passage et arrête une seconde chance en cours
create or replace function public.set_level(tok uuid, uid text, lv int) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  if lv not between 0 and 6 then raise exception 'valeurs_invalides'; end if;
  update app.accounts set level = lv, level_since = now(), second_since = null where id = uid and role = 'eleve' and level <> lv;
end $$;

-- Niveau 0 : choisi par l'enseignant, l'élève y reste tant qu'il n'est pas retiré (pas de passage automatique vers le niveau 1)
alter table app.accounts add column if not exists level0_from int;

create or replace function public.set_level(tok uuid, uid text, lv int) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  if lv not between 0 and 6 then raise exception 'valeurs_invalides'; end if;
  update app.accounts
     set level0_from = case when lv = 0 then coalesce(level0_from, level) else null end,
         level = lv, level_since = now(), second_since = null
   where id = uid and role = 'eleve' and level <> lv;
end $$;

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
    update app.accounts set level = level + 1, level_since = now(), second_since = null where id = me and level between 1 and 5; -- le niveau 0 est choisi par l'enseignant : pas de passage automatique
  end if;
  return rid;
end $$;


create or replace function public.teacher_data(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  return jsonb_build_object(
    'accounts', (select jsonb_agg(jsonb_build_object('id', a.id, 'level', a.level, 'pwd', a.pwd_hash is not null, 'perfect', app.perfect_count(a.id), 'prev', a.level0_from,
                   'second', case when a.second_since is null then null else
                     (select jsonb_build_object('n', count(*), 'done', count(*) filter (where s.redone)) from app.second_list(a.id, a.second_since) s) end) order by a.id)
                 from app.accounts a where a.role = 'eleve'),
    'dictations', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'lv', level, 't', title, 'x', body, 'h', hints) order by level, created_at)
                 from app.dictations), '[]'),
    'results', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'a', account_id, 'd', dictation_id, 't', dictation_title,
                 'date', created_at, 'score', score, 'err', err, 'cats', cats, 'miss', miss, 'ex', ex) order by created_at)
                 from app.results), '[]'));
end $$;

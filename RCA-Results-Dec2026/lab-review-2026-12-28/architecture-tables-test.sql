\set ON_ERROR_STOP on
\set QUIET on
CREATE FUNCTION pg_temp.must_fail(what TEXT, want TEXT, stmt TEXT) RETURNS TEXT LANGUAGE plpgsql AS $$
BEGIN
  BEGIN EXECUTE stmt; EXCEPTION WHEN OTHERS THEN
    IF SQLSTATE <> want THEN RAISE EXCEPTION '% was refused for the wrong reason: % %', what, SQLSTATE, SQLERRM; END IF;
    RETURN 'ok   refused: ' || what || '  [' || SQLSTATE || ']'; END;
  RAISE EXCEPTION 'NOT refused: %', what;
END $$;
CREATE FUNCTION pg_temp.must_be(what TEXT, got TEXT, want TEXT) RETURNS TEXT LANGUAGE plpgsql AS $$
BEGIN IF got IS DISTINCT FROM want THEN RAISE EXCEPTION '%: got %, want %', what, got, want; END IF; RETURN 'ok   ' || what || ' = ' || coalesce(want,'nothing'); END $$;
\t on
\pset format unaligned
SELECT pg_temp.must_be('the test runs without superuser or bypass rights', (SELECT rolsuper::text || rolbypassrls::text FROM pg_roles WHERE rolname = current_user), 'falsefalse');

BEGIN; SELECT set_config('app.tenant_id','acme',true) \g /dev/null
INSERT INTO dependency_source_approvals VALUES ('acme','aaaaaaaa-0000-0000-0000-000000000001','controller','vmanage-1',ARRAY['tunnel'],'dana@acme','2026-12-01','2027-06-01','p1');
-- one circuit accepted by a person, one tunnel accepted through its source
INSERT INTO dependency_relations VALUES
 ('acme','00000000-0000-0000-0000-000000000001',1,'service','service:payroll','circuit','circuit:ckt-7','uses_circuit','forward','vrf-blue','','person','','ticket:1','dana@acme','2026-12-01'),
 ('acme','00000000-0000-0000-0000-000000000002',1,'tunnel_end','tunnel_end:edge-a/mpls','tunnel_end','tunnel_end:edge-b/mpls','tunnel','both','vpn-200','','controller','vmanage-1','rec:9','connector','2026-12-01');
INSERT INTO dependency_decisions VALUES
 ('acme','00000000-0000-0000-0000-000000000001',1,1,'accepted','dana@acme',NULL,'2026-12-01','2026-12-01','2027-05-30','p1'),
 ('acme','00000000-0000-0000-0000-000000000002',1,1,'accepted',NULL,'aaaaaaaa-0000-0000-0000-000000000001','2026-12-01','2026-12-01','2027-05-30','p1');
INSERT INTO dependency_sightings VALUES
 ('acme','00000000-0000-0000-0000-000000000002',1,'vmanage-1','2026-12-10 10:00Z','seen','15 min','rec:10');
\echo == D. an approval is not freshness
SELECT pg_temp.must_be('tunnel, 5 minutes after it was seen', (SELECT freshness FROM dependency_at('2026-12-10 10:05Z') WHERE relation_id::text LIKE '%2'), 'current');
SELECT pg_temp.must_be('tunnel, a day later, still approved', (SELECT freshness FROM dependency_at('2026-12-11 10:00Z') WHERE relation_id::text LIKE '%2'), 'unknown');
SELECT pg_temp.must_be('circuit accepted by a person, never observed', (SELECT freshness FROM dependency_at('2026-12-11') WHERE relation_id::text LIKE '%1'), 'unknown');
INSERT INTO dependency_sightings VALUES ('acme','00000000-0000-0000-0000-000000000002',1,'vmanage-1','2026-12-12 10:00Z','gone','15 min','rec:11');
SELECT pg_temp.must_be('tunnel after its source said it is gone', (SELECT freshness FROM dependency_at('2026-12-12 10:01Z') WHERE relation_id::text LIKE '%2'), 'withdrawn');
SELECT pg_temp.must_be('circuit after its validity ended', (SELECT count(*)::text FROM dependency_at('2027-06-02') WHERE relation_id::text LIKE '%1'), '0');
\echo == B. history
INSERT INTO dependency_relations VALUES ('acme','00000000-0000-0000-0000-000000000001',2,'service','service:payroll','circuit','circuit:ckt-9','uses_circuit','forward','vrf-blue','','person','','ticket:2','dana@acme','2026-12-15');
INSERT INTO dependency_decisions VALUES ('acme','00000000-0000-0000-0000-000000000001',2,1,'accepted','dana@acme',NULL,'2026-12-15','2026-12-15','2027-06-13','p1');
INSERT INTO dependency_case_refs VALUES ('acme','cccccccc-0000-0000-0000-000000000001',3,'00000000-0000-0000-0000-000000000001',1,1,'unknown');
SELECT pg_temp.must_be('a fault of 10 Dec still reads the old circuit', (SELECT r.to_ref FROM dependency_at('2026-12-10') a JOIN dependency_relations r USING (relation_id, version) WHERE r.relation='uses_circuit'), 'circuit:ckt-7');
SELECT pg_temp.must_be('a fault of 20 Dec reads the new circuit', (SELECT r.to_ref FROM dependency_at('2026-12-20') a JOIN dependency_relations r USING (relation_id, version) WHERE r.relation='uses_circuit'), 'circuit:ckt-9');
SELECT pg_temp.must_be('the kept case finds the version it used', (SELECT r.to_ref FROM dependency_case_refs c JOIN dependency_relations r USING (tenant_id, relation_id, version)), 'circuit:ckt-7');
SELECT pg_temp.must_fail('rewriting a version', '42501', $q$UPDATE dependency_relations SET to_ref='circuit:ckt-1' WHERE version=1 AND relation='uses_circuit'$q$);
SELECT pg_temp.must_fail('rewriting a decision', '42501', $q$UPDATE dependency_decisions SET decided_by='x'$q$);
SELECT pg_temp.must_fail('deleting a decision', '42501', $q$DELETE FROM dependency_decisions$q$);
INSERT INTO dependency_decisions VALUES ('acme','00000000-0000-0000-0000-000000000001',2,2,'revoked','lee@acme',NULL,'2026-12-18',NULL,NULL,'p1','wrong circuit');
SELECT pg_temp.must_be('revoked on 18 Dec: nothing in force on 20 Dec', (SELECT count(*)::text FROM dependency_at('2026-12-20') WHERE relation_id::text LIKE '%1'), '0');
SELECT pg_temp.must_be('and still in force on 16 Dec, as it was then', (SELECT version::text FROM dependency_at('2026-12-16') WHERE relation_id::text LIKE '%1'), '2');
\echo == C. endpoints
SELECT pg_temp.must_fail('a bare address as an endpoint', '23514', $q$INSERT INTO dependency_relations VALUES ('acme',gen_random_uuid(),1,'interface','10.0.0.1','interface','10.0.0.2','adjacent','both','vrf-blue','','person','','t','dana',now())$q$);
SELECT pg_temp.must_fail('a subnet without its network', '23514', $q$INSERT INTO dependency_relations VALUES ('acme',gen_random_uuid(),1,'subnet','subnet:10.0.0.0/24','circuit','circuit:ckt-7','uses_circuit','forward','','','person','','t','dana',now())$q$);
SELECT pg_temp.must_fail('a circuit "adjacent" to a service', '23514', $q$INSERT INTO dependency_relations VALUES ('acme',gen_random_uuid(),1,'service','service:a','circuit','circuit:b','adjacent','both','vrf-blue','','person','','t','dana',now())$q$);
\echo == E. what one approval of a source allows
SELECT pg_temp.must_fail('accepting nobody', '23514', $q$INSERT INTO dependency_decisions VALUES ('acme','00000000-0000-0000-0000-000000000002',1,2,'renewed',NULL,NULL,'2026-12-13','2026-12-13','2027-01-01','p1')$q$);
SELECT pg_temp.must_fail('validity longer than the approval', '42501', $q$INSERT INTO dependency_decisions VALUES ('acme','00000000-0000-0000-0000-000000000002',1,2,'renewed',NULL,'aaaaaaaa-0000-0000-0000-000000000001','2026-12-13','2026-12-13','2027-12-01','p1')$q$);
INSERT INTO dependency_relations VALUES ('acme','00000000-0000-0000-0000-000000000003',1,'interface','interface:sw1/1','interface','interface:sw2/1','adjacent','both','','','controller','vmanage-1','rec:12','connector','2026-12-13');
SELECT pg_temp.must_fail('a kind of relationship the approval does not name', '42501', $q$INSERT INTO dependency_decisions VALUES ('acme','00000000-0000-0000-0000-000000000003',1,1,'accepted',NULL,'aaaaaaaa-0000-0000-0000-000000000001','2026-12-13','2026-12-13','2027-01-01','p1')$q$);
UPDATE dependency_source_approvals SET revoked_by='lee@acme', revoked_at='2026-12-20';
SELECT pg_temp.must_be('its tunnels before the approval was revoked', (SELECT count(*)::text FROM dependency_at('2026-12-19') WHERE relation_id::text LIKE '%2'), '1');
SELECT pg_temp.must_be('its tunnels after', (SELECT count(*)::text FROM dependency_at('2026-12-21') WHERE relation_id::text LIKE '%2'), '0');
SELECT pg_temp.must_fail('undoing the revocation', '42501', $q$UPDATE dependency_source_approvals SET revoked_by=NULL, revoked_at=NULL$q$);
COMMIT;
\echo == A. tenants
BEGIN; SELECT set_config('app.tenant_id','globex',true) \g /dev/null
SELECT pg_temp.must_be('another tenant sees', (SELECT count(*)::text FROM dependency_relations), '0');
SELECT pg_temp.must_be('and reads through the function', (SELECT count(*)::text FROM dependency_at('2026-12-10')), '0');
SELECT pg_temp.must_fail('writing a row for acme', '42501', $q$INSERT INTO dependency_relations VALUES ('acme',gen_random_uuid(),1,'service','service:a','circuit','circuit:b','uses_circuit','forward','v','','person','','t','x',now())$q$);
SELECT pg_temp.must_fail('deciding about a relationship of acme', '23503', $q$INSERT INTO dependency_decisions VALUES ('globex','00000000-0000-0000-0000-000000000001',1,1,'rejected','x',NULL,now(),NULL,NULL,'p1')$q$);
SELECT pg_temp.must_be('retiring everything it can reach', dependency_retire('0 days')::text, '0');
COMMIT;
BEGIN; SELECT set_config('app.tenant_id','*',true) \g /dev/null
SELECT pg_temp.must_be('a session set to "*" sees', (SELECT count(*)::text FROM dependency_relations), '0');
SELECT pg_temp.must_fail('a row owned by "*"', '42501', $q$INSERT INTO dependency_relations VALUES ('*',gen_random_uuid(),1,'service','service:a','circuit','circuit:b','uses_circuit','forward','v','','person','','t','x',now())$q$);
COMMIT;
BEGIN; SELECT pg_temp.must_be('a session without a tenant sees', (SELECT count(*)::text FROM dependency_relations), '0'); COMMIT;
\echo == F. retention
BEGIN; SELECT set_config('app.tenant_id','acme',true) \g /dev/null
INSERT INTO dependency_relations VALUES
 ('acme','00000000-0000-0000-0000-000000000004',1,'service','service:old','circuit','circuit:ckt-2','uses_circuit','forward','v','','person','','t','dana','2025-01-01'),
 ('acme','00000000-0000-0000-0000-000000000005',1,'service','service:old2','circuit','circuit:ckt-3','uses_circuit','forward','v','','person','','t','dana','2025-01-01');
INSERT INTO dependency_decisions VALUES
 ('acme','00000000-0000-0000-0000-000000000004',1,1,'accepted','dana',NULL,'2025-01-01','2025-01-01','2025-07-01','p1'),
 ('acme','00000000-0000-0000-0000-000000000005',1,1,'accepted','dana',NULL,'2025-01-01','2025-01-01','2025-07-01','p1');
INSERT INTO dependency_case_refs VALUES ('acme','cccccccc-0000-0000-0000-000000000002',1,'00000000-0000-0000-0000-000000000005',1,1,'unknown');
SELECT pg_temp.must_be('ended long ago, two of them, one used by a kept case: removed', dependency_retire('90 days')::text, '1');
SELECT pg_temp.must_be('the one the case used is still there', (SELECT count(*)::text FROM dependency_relations WHERE relation_id::text LIKE '%5'), '1');
SELECT pg_temp.must_be('after the case itself is gone', dependency_release_case('cccccccc-0000-0000-0000-000000000002')::text || '/' || dependency_retire('90 days')::text, '1/1');
SELECT pg_temp.must_fail('deleting by hand afterwards', '42501', $q$DELETE FROM dependency_relations$q$);
COMMIT;
\echo == G. an acceptance needs a beginning and an end
BEGIN; SELECT set_config('app.tenant_id','initech',true) \g /dev/null
INSERT INTO dependency_source_approvals VALUES
 ('initech','bbbbbbbb-0000-0000-0000-000000000001','controller','ctl-a',ARRAY['tunnel'],'kim@initech','2026-12-01','2027-06-01','p1'),
 ('initech','bbbbbbbb-0000-0000-0000-000000000002','neighbor','ctl-b',ARRAY['tunnel'],'kim@initech','2026-12-01','2027-06-01','p1');
INSERT INTO dependency_relations VALUES
 ('initech','10000000-0000-0000-0000-000000000001',1,'tunnel_end','tunnel_end:e1/mpls','tunnel_end','tunnel_end:e2/mpls','tunnel','both','vpn-1','','controller','ctl-a','r:1','connector','2026-12-01'),
 ('initech','10000000-0000-0000-0000-000000000002',1,'service','service:crm','circuit','circuit:c1','uses_circuit','forward','vrf-1','','person','','t:1','kim','2026-12-01');
SELECT pg_temp.must_fail('accepted by a person, no end (valid_to is null)', '23514', $q$INSERT INTO dependency_decisions VALUES ('initech','10000000-0000-0000-0000-000000000002',1,1,'accepted','kim',NULL,'2026-12-01','2026-12-01',NULL,'p1')$q$);
SELECT pg_temp.must_fail('accepted through a source, no end', '23514', $q$INSERT INTO dependency_decisions VALUES ('initech','10000000-0000-0000-0000-000000000001',1,1,'accepted',NULL,'bbbbbbbb-0000-0000-0000-000000000001','2026-12-01','2026-12-01',NULL,'p1')$q$);
SELECT pg_temp.must_fail('accepted without a beginning', '23514', $q$INSERT INTO dependency_decisions VALUES ('initech','10000000-0000-0000-0000-000000000002',1,1,'accepted','kim',NULL,'2026-12-01',NULL,'2027-01-01','p1')$q$);
SELECT pg_temp.must_fail('an end that is not after the beginning', '23514', $q$INSERT INTO dependency_decisions VALUES ('initech','10000000-0000-0000-0000-000000000002',1,1,'accepted','kim',NULL,'2026-12-01','2026-12-01','2026-12-01','p1')$q$);
SELECT pg_temp.must_fail('a rejection with an end', '23514', $q$INSERT INTO dependency_decisions VALUES ('initech','10000000-0000-0000-0000-000000000002',1,1,'rejected','kim',NULL,'2026-12-01',NULL,'2027-01-01','p1')$q$);
INSERT INTO dependency_decisions VALUES
 ('initech','10000000-0000-0000-0000-000000000001',1,1,'accepted',NULL,'bbbbbbbb-0000-0000-0000-000000000001','2026-12-01','2026-12-01','2027-05-30','p1'),
 ('initech','10000000-0000-0000-0000-000000000002',1,1,'accepted','kim',NULL,'2026-12-01','2026-12-01','2027-02-01','p1');
SELECT pg_temp.must_fail('renewed, no end', '23514', $q$INSERT INTO dependency_decisions VALUES ('initech','10000000-0000-0000-0000-000000000002',1,2,'renewed','kim',NULL,'2027-01-10','2027-02-01',NULL,'p1')$q$);
SELECT pg_temp.must_fail('a decision dated before the last one', '23514', $q$INSERT INTO dependency_decisions VALUES ('initech','10000000-0000-0000-0000-000000000002',1,2,'revoked','kim',NULL,'2026-11-01',NULL,NULL,'p1')$q$);
SELECT pg_temp.must_fail('a decision that skips a number', '23514', $q$INSERT INTO dependency_decisions VALUES ('initech','10000000-0000-0000-0000-000000000002',1,3,'revoked','kim',NULL,'2026-12-20',NULL,NULL,'p1')$q$);
\echo == H. sources that contradict each other
CREATE FUNCTION pg_temp.fresh(at TIMESTAMPTZ) RETURNS TEXT LANGUAGE sql AS $$SELECT freshness FROM dependency_at(at) WHERE relation_id::text LIKE '1%1'$$;
CREATE FUNCTION pg_temp.saw(who TEXT, seen_at TIMESTAMPTZ, what TEXT, good INTERVAL, ref TEXT, row_id UUID DEFAULT '10000000-0000-0000-0000-000000000001') RETURNS VOID LANGUAGE sql AS
 $$INSERT INTO dependency_sightings VALUES ('initech',row_id,1,who,seen_at,what,good,ref)$$;
SAVEPOINT s; SELECT pg_temp.saw('ctl-a','2026-12-10 10:00Z','seen','15 min','1'), pg_temp.saw('ctl-b','2026-12-10 10:00Z','gone','15 min','2') \g /dev/null
SELECT pg_temp.must_be('two sources, one moment, "seen" then "gone"', pg_temp.fresh('2026-12-10 10:05Z'), 'conflicting');
SELECT pg_temp.must_be('and both statements are shown', (SELECT array_to_string(statements,'; ') FROM dependency_at('2026-12-10 10:05Z') WHERE relation_id::text LIKE '1%1'), 'ctl-a seen 2026-12-10 10:00:00.000000; ctl-b gone 2026-12-10 10:00:00.000000');
ROLLBACK TO s; SELECT pg_temp.saw('ctl-b','2026-12-10 10:00Z','gone','15 min','2'), pg_temp.saw('ctl-a','2026-12-10 10:00Z','seen','15 min','1') \g /dev/null
SELECT pg_temp.must_be('the same, written in the other order', pg_temp.fresh('2026-12-10 10:05Z'), 'conflicting');
ROLLBACK TO s; SELECT pg_temp.saw('ctl-b','2026-12-10 10:00Z','seen','15 min','2'), pg_temp.saw('ctl-a','2026-12-10 10:00Z','gone','15 min','1') \g /dev/null
SELECT pg_temp.must_be('the same, with the sources exchanged', pg_temp.fresh('2026-12-10 10:05Z'), 'conflicting');
ROLLBACK TO s; SELECT pg_temp.saw('ctl-a','2026-12-10 10:00Z','seen','15 min','1'), pg_temp.saw('ctl-a','2026-12-10 10:00Z','gone','15 min','2') \g /dev/null
SELECT pg_temp.must_be('one source says both for one moment', pg_temp.fresh('2026-12-10 10:05Z'), 'conflicting');
SELECT pg_temp.must_fail('an exact repeat of a statement', '23505', $q$SELECT pg_temp.saw('ctl-a','2026-12-10 10:00Z','gone','15 min','2')$q$);
ROLLBACK TO s; SELECT pg_temp.saw('ctl-a','2026-12-10 10:00Z','seen','1 day','1'), pg_temp.saw('ctl-b','2026-12-10 12:00Z','gone','15 min','2') \g /dev/null
SELECT pg_temp.must_be('a later "gone" stands against an older sighting, also when it has aged', pg_temp.fresh('2026-12-10 13:00Z'), 'conflicting');
SELECT pg_temp.must_be('before that "gone" was said', pg_temp.fresh('2026-12-10 11:00Z'), 'current');
SELECT pg_temp.must_be('when the sighting has aged too, the last word is "gone"', pg_temp.fresh('2026-12-12 13:00Z'), 'withdrawn');
ROLLBACK TO s; SELECT pg_temp.saw('ctl-b','2026-12-10 10:00Z','gone','15 min','2'), pg_temp.saw('ctl-a','2026-12-10 10:05Z','seen','15 min','1') \g /dev/null
SELECT pg_temp.must_be('seen again by another source while "gone" still counts', pg_temp.fresh('2026-12-10 10:10Z'), 'conflicting');
SELECT pg_temp.must_be('and once "gone" no longer counts', pg_temp.fresh('2026-12-10 10:16Z'), 'current');
SELECT pg_temp.must_be('and later, with nothing new', pg_temp.fresh('2026-12-10 11:00Z'), 'unknown');
ROLLBACK TO s; SELECT pg_temp.saw('ctl-a','2026-12-10 10:00Z','gone','15 min','2'), pg_temp.saw('ctl-a','2026-12-10 10:05Z','seen','15 min','1') \g /dev/null
SELECT pg_temp.must_be('a source that corrects itself is no conflict', pg_temp.fresh('2026-12-10 10:10Z'), 'current');
-- the same tunnel, stored a second time by another source and written from its other end
ROLLBACK TO s; INSERT INTO dependency_relations VALUES ('initech','20000000-0000-0000-0000-000000000009',1,'tunnel_end','tunnel_end:e2/mpls','tunnel_end','tunnel_end:e1/mpls','tunnel','both','vpn-1','','neighbor','ctl-b','r:2','connector','2026-12-01');
SELECT pg_temp.saw('ctl-a','2026-12-10 10:00Z','seen','15 min','1'), pg_temp.saw('ctl-b','2026-12-10 10:00Z','gone','15 min','2','20000000-0000-0000-0000-000000000009') \g /dev/null
SELECT pg_temp.must_be('"gone" written to a second row of the same tunnel counts too', pg_temp.fresh('2026-12-10 10:05Z'), 'conflicting');
ROLLBACK TO s;
\echo == I. which version is in force
CREATE FUNCTION pg_temp.in_force(at TIMESTAMPTZ) RETURNS TEXT LANGUAGE sql AS $$SELECT r.to_ref FROM dependency_at(at) a JOIN dependency_relations r USING (relation_id, version) WHERE relation_id::text LIKE '1%2'$$;
CREATE FUNCTION pg_temp.version(n INTEGER, circuit TEXT, made TIMESTAMPTZ) RETURNS VOID LANGUAGE sql AS
 $$INSERT INTO dependency_relations VALUES ('initech','10000000-0000-0000-0000-000000000002',n,'service','service:crm','circuit',circuit,'uses_circuit','forward','vrf-1','','person','','t:'||n,'kim',made)$$;
SELECT pg_temp.version(2,'circuit:c2','2026-12-05') \g /dev/null
INSERT INTO dependency_decisions VALUES ('initech','10000000-0000-0000-0000-000000000002',2,1,'rejected','lee',NULL,'2026-12-06',NULL,NULL,'p1');
SELECT pg_temp.must_be('a rejected correction ends nothing', pg_temp.in_force('2026-12-07'), 'circuit:c1');
SELECT pg_temp.version(3,'circuit:c3','2026-12-08') \g /dev/null
INSERT INTO dependency_decisions VALUES ('initech','10000000-0000-0000-0000-000000000002',3,1,'accepted','lee',NULL,'2026-12-08','2026-12-20','2027-02-01','p1');
SELECT pg_temp.must_be('a planned change does not count before its day', pg_temp.in_force('2026-12-10'), 'circuit:c1');
SELECT pg_temp.must_be('and counts from it', pg_temp.in_force('2026-12-21'), 'circuit:c3');
INSERT INTO dependency_decisions VALUES ('initech','10000000-0000-0000-0000-000000000002',1,2,'revoked','lee',NULL,'2026-12-22',NULL,NULL,'p1');
SELECT pg_temp.must_be('a late decision about the replaced version ends nothing', pg_temp.in_force('2026-12-23'), 'circuit:c3');
INSERT INTO dependency_decisions VALUES ('initech','10000000-0000-0000-0000-000000000002',3,2,'renewed','lee',NULL,'2027-01-10','2027-02-01','2027-08-01','p1');
SELECT pg_temp.must_be('renewed early: no gap before the renewal begins', pg_temp.in_force('2027-01-15'), 'circuit:c3');
SELECT pg_temp.must_be('and none after', pg_temp.in_force('2027-03-01'), 'circuit:c3');
\echo == J. another tenant says something about the same names
SELECT pg_temp.saw('ctl-a','2026-12-10 10:00Z','seen','15 min','1') \g /dev/null
COMMIT;
BEGIN; SELECT set_config('app.tenant_id','umbrella',true) \g /dev/null
INSERT INTO dependency_relations VALUES ('umbrella','30000000-0000-0000-0000-000000000001',1,'tunnel_end','tunnel_end:e1/mpls','tunnel_end','tunnel_end:e2/mpls','tunnel','both','vpn-1','','controller','ctl-a','r:1','connector','2026-12-01');
INSERT INTO dependency_sightings VALUES ('umbrella','30000000-0000-0000-0000-000000000001',1,'ctl-z','2026-12-10 10:01Z','gone','15 min','9');
COMMIT;
BEGIN; SELECT set_config('app.tenant_id','initech',true) \g /dev/null
SELECT pg_temp.must_be('its "gone" is not heard here', (SELECT freshness || ' / ' || array_to_string(statements,'; ') FROM dependency_at('2026-12-10 10:05Z') WHERE relation_id::text LIKE '1%1'), 'current / ctl-a seen 2026-12-10 10:00:00.000000');
COMMIT;
\echo ALL PASSED

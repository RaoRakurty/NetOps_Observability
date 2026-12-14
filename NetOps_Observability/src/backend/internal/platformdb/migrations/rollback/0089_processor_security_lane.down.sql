-- Rollback for 0089_processor_security_lane.sql. NOT VALID: rows saved for the
-- security lane since are kept, and only new ones are refused again.
ALTER TABLE pipeline_processors
    DROP CONSTRAINT IF EXISTS pipeline_processors_lane_check;
ALTER TABLE pipeline_processors
    ADD CONSTRAINT pipeline_processors_lane_check
    CHECK (lane IN ('applogs','syslog','snmptrap','cloudlogs','flows')) NOT VALID;

-- The migrator is FORWARD-ONLY and never removes a row from schema_migrations;
-- without this the constraint would never be dropped again.
DELETE FROM schema_migrations WHERE version = '0089_processor_security_lane.sql';

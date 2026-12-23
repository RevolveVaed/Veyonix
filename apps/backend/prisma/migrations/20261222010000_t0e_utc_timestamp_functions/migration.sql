-- T0E-BE-002: Pin SECURITY DEFINER timestamp-comparing functions to UTC so
-- Prisma TIMESTAMP(3) WITHOUT TIME ZONE (stored in UTC) comparisons against
-- NOW() behave deterministically regardless of host or PostgreSQL cluster
-- TimeZone (e.g., Asia/Kolkata UTC+05:30).

ALTER FUNCTION veyonix_consume_enrollment_token(TEXT) SET timezone = 'UTC';
ALTER FUNCTION veyonix_cleanup_expired_records(TIMESTAMPTZ, INTEGER) SET timezone = 'UTC';

-- migrate:up
CREATE UNIQUE INDEX users_email_unique_idx
ON users (LOWER(email))
WHERE email IS NOT NULL;

-- migrate:down
DROP INDEX users_email_unique_idx;

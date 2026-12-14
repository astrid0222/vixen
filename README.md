# VIXEN starter
Uses Supabase HTTPS Data API instead of PostgreSQL socket connections. Existing three public tables must exist. Keep RLS enabled and anon/authenticated access revoked. Run in Supabase SQL Editor:

```sql
GRANT USAGE ON SCHEMA public TO service_role;
GRANT SELECT, INSERT, DELETE ON public.users, public.advertisements, public.promotion_groups TO service_role;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO service_role;
```

Deploy source files to a private GitHub repository, then create a Python Web Service on Render. Build command: `pip install -r requirements.txt`. Start command: `gunicorn --bind 0.0.0.0:$PORT app:app`. Set environment variables SUPABASE_URL (project URL), SUPABASE_SERVICE_ROLE_KEY (server-only service_role key), SECRET_KEY (random secret, use Render generate). Never commit keys. Rotate previously exposed database password and Telegram credentials as applicable. No database password needed by this app. HTTPS required for session cookies. Existing SQLite data is not migrated. Telegram sending and account linking are not implemented. This is a starter, not production-audited; rate limits are in-memory and need shared storage and correct proxy configuration for production. Test with dummy accounts before inviting users.

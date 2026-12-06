# Deploy EduTutor API: Vercel + Supabase

## 0. Repo layout (what goes where)
```
api/index.js          <- new (this folder)
vercel.json           <- new
src/server.js         <- replace with patched server.js
src/db/pool.js        <- replace with patched pool.js
src/db/handler.js, src/db/migrate.js, scripts/, prisma/  <- unchanged
.env.example          <- replace
```

## 1. Supabase
1. Create a project; save the database password.
2. Run the migration from your machine using the **Direct connection** (port 5432):
   ```bash
   DATABASE_URL="postgresql://postgres:<PASSWORD>@db.<ref>.supabase.co:5432/postgres" \
   DATABASE_SSL=true DATABASE_SSL_REJECT_UNAUTHORIZED=false npm run db:migrate
   ```
   (If your network is IPv4-only and the direct host fails, use the "Session pooler" string, port 5432.)
3. Paste `supabase-rls.sql` into Supabase > SQL Editor and run it.

## 2. Vercel
1. Push the repo to GitHub, then Vercel > Add New > Project > import it. Framework: **Other**.
2. Add env vars from `.env.example` (Transaction pooler URL on port 6543, no `?sslmode`).
3. Deploy.

## 3. Verify
```bash
curl https://<app>.vercel.app/health   # {"status":"ok",...}
curl https://<app>.vercel.app/ready    # {"status":"ready","storage":"postgresql"}
```
`/ready` returning `postgresql` proves Vercel -> Supabase works.

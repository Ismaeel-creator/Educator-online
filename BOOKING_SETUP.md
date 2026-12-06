# Booking requests setup

## What was added
- Public learner request form: `/booking.html`.
- Public API: `POST /v1/bookings`.
- Administrator queue: open the existing administrator page and sign in with `ADMIN_TOKEN`; booking requests appear below tutor and guardian reviews.
- Admin API: `GET /v1/admin/bookings` and `PATCH /v1/admin/bookings/:id/status`.
- New bookings are always `PENDING`; approval is manual. Learners receive an email when the request is received and another email after the educator records a decision.

## Database migration
The migration is `prisma/migrations/202612060001_booking_requests/migration.sql`. The migration runner now applies it after the initial schema migration:

```bash
npm run db:migrate
```

Run this with `DATABASE_URL` set to your Supabase direct connection (port 5432) or the documented session pooler connection. The server uses the configured PostgreSQL connection to write bookings. The table has RLS enabled; browser roles `anon` and `authenticated` are explicitly denied access because booking records contain learner contact information. The trusted server database connection performs the writes and admin reads.

## Email setup
1. Create a Resend account and verify a domain you control.
2. Create an API key with permission to send email.
3. In Vercel project settings, add:
   - `RESEND_API_KEY`: the Resend API key.
   - `BOOKING_FROM_EMAIL`: a sender on the verified domain, for example `AfterSchool 365 <bookings@yourdomain.co.za>`.
4. Redeploy the Vercel project.

New booking notifications are addressed to `razlangeveldt@gmail.com`; a receipt is sent to the learner, and approval, decline and cancellation updates are sent to the learner. Resend's unverified test sender is not suitable for delivering to arbitrary recipients. Verify the sender domain before testing delivery to the requested inbox.

## Test
1. Open `/booking.html` on the deployed site.
2. Submit a future date, valid email and contact number.
3. Check the admin dashboard's Booking requests section.
4. Approve or decline the request and confirm the learner receives the status email.
5. Check Vercel function logs and Resend email logs if delivery fails.

A booking request is not a confirmed lesson until the educator approves it.

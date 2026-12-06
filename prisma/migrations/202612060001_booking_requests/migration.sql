CREATE TYPE booking_status AS ENUM ('PENDING','APPROVED','REJECTED','CANCELLED');

CREATE TABLE bookings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  learner_name VARCHAR(100) NOT NULL,
  learner_email VARCHAR(254) NOT NULL,
  learner_phone VARCHAR(40) NOT NULL,
  curriculum "Curriculum" NOT NULL,
  grade SMALLINT NOT NULL CHECK (grade BETWEEN 10 AND 12),
  subject "Subject" NOT NULL,
  preferred_date DATE NOT NULL,
  preferred_time TIME NOT NULL,
  message VARCHAR(1500),
  status booking_status NOT NULL DEFAULT 'PENDING',
  admin_note VARCHAR(1000),
  notification_status VARCHAR(30) NOT NULL DEFAULT 'PENDING',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (preferred_date >= CURRENT_DATE)
);

CREATE INDEX bookings_status_date_idx ON bookings(status, preferred_date, preferred_time);
CREATE INDEX bookings_created_at_idx ON bookings(created_at DESC);

ALTER TABLE bookings ENABLE ROW LEVEL SECURITY;

-- Booking data contains learner contact details. Public browser roles cannot read or
-- modify it; the trusted server connects with the database owner/service credentials.
CREATE POLICY "booking_public_no_access" ON bookings
  FOR ALL TO anon, authenticated
  USING (false) WITH CHECK (false);

GRANT ALL ON TABLE bookings TO service_role;

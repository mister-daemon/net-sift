/*
  # Create attacks table for ThreatWatch

  1. New Tables
    - `attacks`
      - `id` (bigint, primary key, auto-incrementing)
      - `logged_at` (timestamptz, when attack was logged)
      - `source_ip` (inet, source IP address)
      - `destination_ip` (inet, destination IP address)
      - `source_port` (integer, source port number)
      - `destination_port` (integer, destination port number)
      - `attack_type` (text, type of attack)
      - `latitude` (decimal, geolocation latitude)
      - `longitude` (decimal, geolocation longitude)
      - `payload_snippet` (text, attack payload sample)

  2. Security
    - Enable RLS on `attacks` table
    - Add policy for authenticated users to read attack data
*/

CREATE TABLE IF NOT EXISTS attacks (
  id bigserial PRIMARY KEY,
  logged_at timestamptz DEFAULT now(),
  source_ip inet NOT NULL,
  destination_ip inet NOT NULL,
  source_port integer NOT NULL CHECK (source_port >= 0 AND source_port <= 65535),
  destination_port integer NOT NULL CHECK (destination_port >= 0 AND destination_port <= 65535),
  attack_type text NOT NULL,
  latitude decimal(10, 8),
  longitude decimal(11, 8),
  payload_snippet text
);

ALTER TABLE attacks ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Authenticated users can read attack data"
  ON attacks
  FOR SELECT
  TO authenticated
  USING (true);

CREATE POLICY "Service role can insert attack data"
  ON attacks
  FOR INSERT
  TO service_role
  WITH CHECK (true);

-- Create indexes for common queries
CREATE INDEX IF NOT EXISTS idx_attacks_logged_at ON attacks (logged_at DESC);
CREATE INDEX IF NOT EXISTS idx_attacks_source_ip ON attacks (source_ip);
CREATE INDEX IF NOT EXISTS idx_attacks_attack_type ON attacks (attack_type);
CREATE INDEX IF NOT EXISTS idx_attacks_geolocation ON attacks (latitude, longitude);
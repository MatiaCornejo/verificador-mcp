CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT);
CREATE TABLE subscriptions (id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers(id) ON DELETE SET NULL, email TEXT);
ALTER TABLE subscriptions ENABLE ROW LEVEL SECURITY;
CREATE POLICY approved ON subscriptions FOR SELECT TO authenticated USING (customer_id = 1);

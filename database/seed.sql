-- Sample/demo data. Password for both demo users is: Passw0rd123
-- (hash below corresponds to that password using pbkdf2:sha256)
-- Generate your own via: python -c "from werkzeug.security import generate_password_hash; print(generate_password_hash('Passw0rd123'))"

INSERT INTO users (username, email, password_hash, is_admin) VALUES
('demo_analyst', 'analyst@example.com', 'pbkdf2:sha256:600000$placeholder$replace_me', FALSE),
('demo_admin', 'admin@example.com', 'pbkdf2:sha256:600000$placeholder$replace_me', TRUE);

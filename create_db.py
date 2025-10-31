import sqlite3

conn = sqlite3.connect('fraud_detection.db')
cursor = conn.cursor()

# Create users table
cursor.execute('''
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username VARCHAR(100) UNIQUE NOT NULL,
  email VARCHAR(100) UNIQUE NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
)
''')

# Create transactions table
cursor.execute('''
CREATE TABLE IF NOT EXISTS transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  amount FLOAT NOT NULL,
  transaction_type VARCHAR(50),
  location VARCHAR(100),
  merchant_category VARCHAR(100),
  status VARCHAR(20),
  timestamp DATETIME,
  FOREIGN KEY (user_id) REFERENCES users(id)
)
''')

# Create fraud_flags table
cursor.execute('''
CREATE TABLE IF NOT EXISTS fraud_flags (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  transaction_id INTEGER NOT NULL,
  risk_score FLOAT,
  flag_reason TEXT,
  flagged_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (transaction_id) REFERENCES transactions(id)
)
''')

# Create config_settings table
cursor.execute('''
CREATE TABLE IF NOT EXISTS config_settings (
  key VARCHAR(50) PRIMARY KEY,
  value VARCHAR(100)
)
''')

conn.commit()
conn.close()

print("Database and all tables created successfully.")

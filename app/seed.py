import os
import time
import MySQLdb
from werkzeug.security import generate_password_hash

def wait_for_db(max_retries=30):
    for i in range(max_retries):
        try:
            conn = MySQLdb.connect(
                host=os.environ.get('MYSQL_HOST', 'db'),
                user=os.environ.get('MYSQL_USER', 'appuser'),
                password=os.environ.get('MYSQL_PASSWORD', 'apppass'),
                db=os.environ.get('MYSQL_DB', 'access_matrix')
            )
            print("✓ Database connected!")
            return conn
        except Exception as e:
            print(f"  Waiting for DB... ({i+1}/{max_retries}) - {e}")
            time.sleep(2)
    raise Exception("Could not connect to database")

def seed():
    conn = wait_for_db()
    cur = conn.cursor()
    
    users = [
        ('Admin Sistema', 'admin@sistema.com', 'Admin@123', 1, 'AS'),
        ('João Silva', 'joao@sistema.com', 'User@123', 2, 'JS'),
        ('Ana Souza', 'ana@sistema.com', 'Analyst@123', 3, 'AS'),
    ]
    
    for name, email, password, profile_id, avatar in users:
        pw_hash = generate_password_hash(password)
        try:
            cur.execute("""
                INSERT INTO users (name, email, password_hash, profile_id, avatar_initials)
                VALUES (%s, %s, %s, %s, %s)
                ON DUPLICATE KEY UPDATE password_hash = %s
            """, (name, email, pw_hash, profile_id, avatar, pw_hash))
            print(f"✓ User seeded: {email}")
        except Exception as e:
            print(f"  Error seeding {email}: {e}")
    
    conn.commit()
    cur.close()
    conn.close()
    print("✓ Seeding complete!")

if __name__ == '__main__':
    seed()

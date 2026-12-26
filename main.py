import sqlite3

connection = sqlite3.connect("security.db")
cursor = connection.cursor()
cursor.execute("PRAGMA foreign_keys = ON")


# ---------- Створення таблиць ----------

def create_tables():
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS EventSources (
        id INTEGER PRIMARY KEY,
        name TEXT UNIQUE,
        location TEXT,
        type TEXT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS EventTypes (
        id INTEGER PRIMARY KEY,
        type_name TEXT UNIQUE,
        severity TEXT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS SecurityEvents (
        id INTEGER PRIMARY KEY,
        timestamp DATETIME,
        source_id INTEGER,
        event_type_id INTEGER,
        message TEXT,
        ip_address TEXT,
        username TEXT,
        FOREIGN KEY (source_id) REFERENCES EventSources(id),
        FOREIGN KEY (event_type_id) REFERENCES EventTypes(id)
    )
    """)
    connection.commit()


# ---------- Додавання даних ----------

def new_source(name, location, source_type):
    cursor.execute(
        "INSERT OR IGNORE INTO EventSources (name, location, type) VALUES (?, ?, ?)",
        (name, location, source_type)
    )
    connection.commit()

def new_event_type(name, severity):
    cursor.execute(
        "INSERT OR IGNORE INTO EventTypes (type_name, severity) VALUES (?, ?)",
        (name, severity)
    )
    connection.commit()

def new_event(source_id, type_id, message, ip, user):
    cursor.execute(
        """
        INSERT INTO SecurityEvents
        (timestamp, source_id, event_type_id, message, ip_address, username)
        VALUES (datetime('now'), ?, ?, ?, ?, ?)
        """,
        (source_id, type_id, message, ip, user)
    )
    connection.commit()

def fill_data():
    new_event_type("Login Success", "Informational")
    new_event_type("Login Failed", "Warning")
    new_event_type("Port Scan Detected", "Warning")
    new_event_type("Malware Alert", "Critical")

    new_source("Main_Firewall", "10.0.0.1", "Firewall")
    new_source("Site_Server", "10.0.0.2", "Web Server")
    new_source("IDS_Office", "10.0.0.3", "IDS")

    # тестові події додаємо тільки один раз
    cursor.execute("SELECT COUNT(*) FROM SecurityEvents")
    count = cursor.fetchone()[0]

    if count > 0:
        return

    # 7 невдалих спроб з однієї адреси
    for i in range(7):
        new_event(2, 2, "Wrong password", "10.0.0.100", "admin")

    new_event(2, 1, "Login successful", "10.0.0.15", "student")
    new_event(2, 2, "Wrong password", "10.0.0.25", "student")
    new_event(1, 3, "Port scan detected", "10.0.0.35", None)
    new_event(3, 4, "Malware detected", "10.0.0.45", None)
    new_event(1, 4, "Malware blocked", "10.0.0.55", None)
    new_event(2, 1, "Admin login successful", "10.0.0.65", "admin")


# ---------- Запити ----------

def print_rows(rows):
    if len(rows) == 0:
        print("Нічого не знайдено")
    for row in rows:
        print(row)

def show_failed_logins():
    cursor.execute("""
    SELECT e.timestamp, e.ip_address, e.username, e.message
    FROM SecurityEvents e
    JOIN EventTypes t ON e.event_type_id = t.id
    WHERE t.type_name = 'Login Failed'
    AND e.timestamp >= datetime('now', '-1 day')
    """)
    print_rows(cursor.fetchall())

def show_brute_force():
    cursor.execute("""
    SELECT e.ip_address, COUNT(*)
    FROM SecurityEvents e
    JOIN EventTypes t ON e.event_type_id = t.id
    WHERE t.type_name = 'Login Failed'
    AND e.timestamp >= datetime('now', '-1 hour')
    AND e.ip_address IS NOT NULL
    GROUP BY e.ip_address
    HAVING COUNT(*) > 5
    """)
    print_rows(cursor.fetchall())

def show_critical_events():
    cursor.execute("""
    SELECT s.name, e.timestamp, e.message
    FROM SecurityEvents e
    JOIN EventTypes t ON e.event_type_id = t.id
    JOIN EventSources s ON e.source_id = s.id
    WHERE t.severity = 'Critical'
    AND e.timestamp >= datetime('now', '-7 days')
    ORDER BY s.name
    """)
    print_rows(cursor.fetchall())

def find_by_word(word):
    cursor.execute(
        "SELECT timestamp, ip_address, message FROM SecurityEvents WHERE message LIKE ?",
        ("%" + word + "%",)
    )
    print_rows(cursor.fetchall())


# ---------- Запуск програми ----------

create_tables()
fill_data()

print("\n1. Невдалі входи за 24 години:")
show_failed_logins()

print("\n2. Можливий підбір пароля:")
show_brute_force()

print("\n3. Критичні події за тиждень:")
show_critical_events()

word = "Malware"
print("\n4. Пошук за словом", word)
find_by_word(word)

connection.close()
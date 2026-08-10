from flask import Flask, render_template, request, redirect, url_for, flash, g
import sqlite3
import os
from datetime import datetime, timedelta
import csv
from io import StringIO
from flask import Response
from werkzeug.security import generate_password_hash, check_password_hash


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_BOOKS = os.path.join(BASE_DIR, "data", "test.db")
DB_LOGIN = os.path.join(BASE_DIR, "data", "python1.db")

app = Flask(__name__)
app.secret_key = "replace_this_with_a_random_secret"

FINE_PER_DAY = 100  # change if needed

# -----------------------
# DB helpers & init
# -----------------------
def get_db(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn

def init_databases():
    os.makedirs(os.path.join(BASE_DIR, "data"), exist_ok=True)

    db = get_db(DB_BOOKS)
    cur = db.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS book_info (
        ID TEXT PRIMARY KEY,
        TITLE TEXT NOT NULL,
        AUTHOR TEXT NOT NULL,
        GENRE TEXT NOT NULL,
        COPIES INTEGER NOT NULL,
        LOCATION TEXT NOT NULL
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS book_issued (
        BOOK_ID TEXT NOT NULL,
        STUDENT_ID TEXT NOT NULL,
        ISSUE_DATE TEXT NOT NULL,
        RETURN_DATE TEXT NOT NULL,
        PRIMARY KEY (BOOK_ID, STUDENT_ID)
    );
    """)
    db.commit()
    db.close()

    db2 = get_db(DB_LOGIN)
    cur2 = db2.cursor()
    cur2.execute("""
    CREATE TABLE IF NOT EXISTS login (
        mem_id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        role TEXT DEFAULT 'student',
        student_id TEXT
    );
    """)
    # Migration to add role column if it doesn't exist
    try:
        cur2.execute("ALTER TABLE login ADD COLUMN role TEXT DEFAULT 'student'")
    except sqlite3.OperationalError:
        pass
    
    # Migration to add student_id column if it doesn't exist
    try:
        cur2.execute("ALTER TABLE login ADD COLUMN student_id TEXT")
    except sqlite3.OperationalError:
        pass

    cur2.execute("SELECT 1 FROM login WHERE username=?", ("an@lbms.com",))
    if not cur2.fetchone():
        cur2.execute("INSERT INTO login (username, password, role) VALUES (?, ?, ?)", ("an@lbms.com", "12345678", "admin"))
    else:
        cur2.execute("UPDATE login SET role='admin' WHERE username=?", ("an@lbms.com",))

    cur2.execute("SELECT 1 FROM login WHERE username=?", ("admin@g.g",))
    if not cur2.fetchone():
        cur2.execute("INSERT INTO login (username, password, role) VALUES (?, ?, ?)", ("admin@g.g", "123", "admin"))
    else:
        cur2.execute("UPDATE login SET role='admin', password='123' WHERE username=?", ("admin@g.g",))
    db2.commit()
    db2.close()

init_databases()

# -----------------------
# Simple session (no login lib)
# -----------------------
def is_logged_in():
    return g.get("logged_in", False)

@app.before_request
def load_logged_in():
    g.logged_in = False
    g.user_role = None
    g.student_id = None
    u = request.cookies.get("user")
    if u:
        db = get_db(DB_LOGIN)
        cur = db.cursor()
        cur.execute("SELECT role, student_id FROM login WHERE username=?", (u,))
        row = cur.fetchone()
        db.close()
        if row:
            g.logged_in = True
            g.user_role = row["role"]
            g.student_id = row["student_id"]

@app.before_request
def restrict_access():
    if g.get("logged_in"):
        admin_only_endpoints = [
            'add_book', 'delete_book', 'update_book', 'books_export',
            'students', 'add_student', 'delete_student',
            'return_book', 'activity_export', 'activity_clear', 'activity_delete'
        ]
        if g.user_role == 'student' and request.endpoint in admin_only_endpoints:
            flash("Access denied. Admin privileges required.", "danger")
            return redirect(url_for('books'))

# -----------------------
# Routes
# -----------------------
@app.route("/", methods=["GET"])
def index():
    if not is_logged_in():
        return redirect(url_for("login"))
    if g.get("user_role") == "student":
        return redirect(url_for("books"))
    
    db = get_db(DB_BOOKS)
    cur = db.cursor()
    
    # Stats
    cur.execute("SELECT COUNT(*) as total FROM book_info")
    total_books = cur.fetchone()["total"]
    
    cur.execute("SELECT COUNT(*) as total FROM students")
    total_students = cur.fetchone()["total"]
    
    cur.execute("SELECT COUNT(*) as total FROM book_issued")
    issued_books = cur.fetchone()["total"]
    
    # Calculate overdue and potential fines
    cur.execute("SELECT RETURN_DATE FROM book_issued")
    issued_records = cur.fetchall()
    overdue_count = 0
    total_potential_fine = 0
    today = datetime.now().date()
    
    for rec in issued_records:
        due_date = datetime.fromisoformat(rec["RETURN_DATE"]).date()
        if today > due_date:
            overdue_count += 1
            total_potential_fine += (today - due_date).days * FINE_PER_DAY
            
    # Recent activity
    cur.execute("SELECT * FROM book_issued ORDER BY ISSUE_DATE DESC LIMIT 5")
    recent_activity = cur.fetchall()
    
    db.close()
    
    stats = {
        "total_books": total_books,
        "total_students": total_students,
        "issued_books": issued_books,
        "overdue_count": overdue_count,
        "total_fine": total_potential_fine
    }
    
    return render_template("index.html", stats=stats, recent_activity=recent_activity, today_str=today.isoformat())

# ---------- Auth ----------
@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username","").strip()
        p = request.form.get("password","").strip()
        db = get_db(DB_LOGIN)
        cur = db.cursor()
        cur.execute("SELECT password, role FROM login WHERE username=?", (u,))
        user = cur.fetchone()
        if user:
            stored_p = user["password"]
            role = user["role"]
            # Check if it's a hash or plain text (legacy)
            is_valid = False
            if stored_p.startswith("pbkdf2:sha256:") or stored_p.startswith("scrypt:"):
                is_valid = check_password_hash(stored_p, p)
            else:
                is_valid = (stored_p == p)
            
            if is_valid:
                if role == "admin":
                    resp = redirect(url_for("index"))
                else:
                    resp = redirect(url_for("books"))
                resp.set_cookie("user", u)
                db.close()
                return resp
                
        db.close()
        flash("Invalid credentials", "danger")
    return render_template("login.html")

@app.route("/signup", methods=["GET","POST"])
def signup():
    if request.method == "POST":
        u = request.form.get("username","").strip()
        name = request.form.get("name","").strip().title()
        p = request.form.get("password","").strip()
        cp = request.form.get("confirm_password","").strip()
        
        if not all([u, name, p, cp]):
            flash("All fields are required", "warning")
            return redirect(url_for("signup"))
            
        if p != cp:
            flash("Passwords do not match", "warning")
            return redirect(url_for("signup"))
            
        db_login = get_db(DB_LOGIN)
        cur_l = db_login.cursor()
        
        cur_l.execute("SELECT 1 FROM login WHERE username=?", (u,))
        if cur_l.fetchone():
            db_login.close()
            flash("Username already exists", "danger")
            return redirect(url_for("signup"))
            
        db_books = get_db(DB_BOOKS)
        cur_b = db_books.cursor()
        # Create student table if not exist
        cur_b.execute("""CREATE TABLE IF NOT EXISTS students (
                        ID TEXT PRIMARY KEY,
                        NAME TEXT NOT NULL
                    )""")
        
        # Auto-generate next Student ID (e.g., S001, S002, ...)
        cur_b.execute("SELECT ID FROM students WHERE ID LIKE 'S%' ORDER BY ID DESC")
        rows = cur_b.fetchall()
        max_num = 0
        for r in rows:
            id_val = r["ID"]
            if len(id_val) > 1 and id_val[1:].isdigit():
                max_num = int(id_val[1:])
                break
        
        generated_sid = f"S{max_num + 1:03d}"
        
        # Insert student record
        cur_b.execute("INSERT INTO students (ID, NAME) VALUES (?, ?)", (generated_sid, name))
        db_books.commit()
        db_books.close()
        
        hashed_p = generate_password_hash(p)
        cur_l.execute("INSERT INTO login (username, password, role, student_id) VALUES (?, ?, 'student', ?)", (u, hashed_p, generated_sid))
        db_login.commit()
        db_login.close()
        
        flash(f"Account created! Your Student ID is {generated_sid}. Please log in.", "success")
        return redirect(url_for("login"))
        
    return render_template("signup.html")


@app.route("/logout")
def logout():
    resp = redirect(url_for("login"))
    resp.set_cookie("user", "", expires=0)
    return resp

# ---------- Books ----------
@app.route("/books")
def books():
    if not is_logged_in(): return redirect(url_for("login"))
    q = request.args.get("q","").strip()
    db = get_db(DB_BOOKS)
    cur = db.cursor()
    if q:
        qcap = q.capitalize()
        cur.execute("SELECT * FROM book_info WHERE ID=? OR TITLE=? OR AUTHOR=? OR GENRE=?",
                    (qcap,qcap,qcap,qcap))
    else:
        cur.execute("SELECT * FROM book_info")
    rows = cur.fetchall()
    db.close()
    return render_template("books.html", rows=rows, q=q)

@app.route("/books/add", methods=["GET","POST"])
def add_book():
    if not is_logged_in(): return redirect(url_for("login"))
    if request.method=="POST":
        bid = request.form.get("id","").strip()
        title = request.form.get("title","").strip()
        author = request.form.get("author","").strip()
        genre = request.form.get("genre","").strip()
        copies = request.form.get("copies","0").strip()
        loc = request.form.get("location","").strip()
        if not all([bid,title,author,genre,copies,loc]):
            flash("All fields are required", "warning")
            return redirect(url_for("add_book"))
        try:
            copies_i = int(copies)
        except:
            flash("Copies must be an integer", "warning")
            return redirect(url_for("add_book"))
        db = get_db(DB_BOOKS)
        cur = db.cursor()
        try:
            cur.execute("INSERT INTO book_info VALUES (?,?,?,?,?,?)", (bid.capitalize(), title.capitalize(), author.capitalize(), genre.capitalize(), copies_i, loc.capitalize()))
            db.commit()
            flash("Book added", "success")
            return redirect(url_for("books"))
        except sqlite3.IntegrityError:
            flash("Book ID already exists", "danger")
        finally:
            db.close()
    return render_template("add_book.html")

@app.route("/books/delete/<bid>", methods=["POST"])
def delete_book(bid):
    if not is_logged_in(): return redirect(url_for("login"))
    db = get_db(DB_BOOKS)
    cur = db.cursor()
    cur.execute("SELECT 1 FROM book_issued WHERE BOOK_ID=?", (bid,))
    if cur.fetchone():
        flash("Book is currently issued; cannot delete.", "danger")
    else:
        cur.execute("DELETE FROM book_info WHERE ID=?", (bid,))
        db.commit()
        flash("Book deleted", "success")
    db.close()
    return redirect(url_for("books"))

@app.route("/books/update/<bid>", methods=["POST"])
def update_book(bid):
    if not is_logged_in(): return redirect(url_for("login"))
    copies_delta = request.form.get("delta","0").strip()
    try:
        d = int(copies_delta)
    except:
        flash("Invalid number", "warning")
        return redirect(url_for("books"))
    db = get_db(DB_BOOKS)
    cur = db.cursor()
    if request.form.get("action") == "add":
        cur.execute("UPDATE book_info SET COPIES = COPIES + ? WHERE ID=?", (d, bid))
    else:
        cur.execute("SELECT COPIES FROM book_info WHERE ID=?", (bid,))
        r = cur.fetchone()
        if r and r["COPIES"] >= d:
            cur.execute("UPDATE book_info SET COPIES = COPIES - ? WHERE ID=?", (d, bid))
        else:
            flash("Not enough copies to remove", "warning")
            db.close()
            return redirect(url_for("books"))
    db.commit()
    db.close()
    flash("Updated copies", "success")
    return redirect(url_for("books"))

@app.route("/books/export")
def books_export():
    if not is_logged_in(): return redirect(url_for("login"))
    db = get_db(DB_BOOKS)
    cur = db.cursor()
    cur.execute("SELECT * FROM book_info")
    rows = cur.fetchall()
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(["ID","TITLE","AUTHOR","GENRE","COPIES","LOCATION"])
    for r in rows:
        cw.writerow([r["ID"], r["TITLE"], r["AUTHOR"], r["GENRE"], r["COPIES"], r["LOCATION"]])
    db.close()
    out = si.getvalue()
    return Response(out, mimetype="text/csv",
                    headers={"Content-Disposition":"attachment;filename=books.csv"})

# ---------- Students (simple register table) ----------
@app.route("/students")
def students():
    if not is_logged_in(): return redirect(url_for("login"))
    db = get_db(DB_BOOKS)
    cur = db.cursor()
    # create students table if not exist (non-destructive)
    cur.execute("""CREATE TABLE IF NOT EXISTS students (
                    ID TEXT PRIMARY KEY,
                    NAME TEXT NOT NULL
                )""")
    cur.execute("SELECT * FROM students")
    rows = cur.fetchall()
    db.close()
    return render_template("students.html", rows=rows)

@app.route("/students/add", methods=["GET","POST"])
def add_student():
    if not is_logged_in(): return redirect(url_for("login"))
    if request.method=="POST":
        sid = request.form.get("id","").strip().capitalize()
        name = request.form.get("name","").strip().capitalize()
        if not sid or not name:
            flash("All required", "warning")
            return redirect(url_for("add_student"))
        db = get_db(DB_BOOKS)
        cur = db.cursor()
        try:
            cur.execute("INSERT INTO students VALUES (?, ?)", (sid, name))
            db.commit()
            flash("Student added", "success")
            return redirect(url_for("students"))
        except sqlite3.IntegrityError:
            flash("Student ID exists", "danger")
        finally:
            db.close()
    return render_template("add_student.html")

@app.route("/delete_student/<id>", methods=["POST"])
def delete_student(id):
    if not is_logged_in(): 
        return redirect(url_for("login"))
    
    db = get_db(DB_BOOKS)
    cur = db.cursor()
    
    try:
        # Get all book IDs that this student has issued to restore copies
        cur.execute("SELECT BOOK_ID FROM book_issued WHERE STUDENT_ID=?", (id,))
        issued_books = cur.fetchall()
        for ib in issued_books:
            cur.execute("UPDATE book_info SET COPIES = COPIES + 1 WHERE ID=?", (ib["BOOK_ID"],))
            
        # Delete issued records
        cur.execute("DELETE FROM book_issued WHERE STUDENT_ID=?", (id,))
        
        # Delete student record
        cur.execute("DELETE FROM students WHERE ID=?", (id,))
        db.commit()
        
        # Delete login credentials
        db_login = get_db(DB_LOGIN)
        cur_l = db_login.cursor()
        cur_l.execute("DELETE FROM login WHERE student_id=?", (id,))
        db_login.commit()
        db_login.close()
        
        flash("Student and all associated records deleted successfully", "success")
    except Exception as e:
        flash(f"Error deleting student: {str(e)}", "danger")
    finally:
        db.close()
    
    return redirect(url_for("students"))


# ---------- Issue / Return ----------
@app.route("/issue", methods=["GET","POST"])
def issue():
    if not is_logged_in(): 
        return redirect(url_for("login"))
    
    db = get_db(DB_BOOKS)
    cur = db.cursor()
    
    if request.method == "POST":
        bid = request.form.get("book_id","").strip().capitalize()
        sid = request.form.get("student_id","").strip().capitalize()
        
        if not bid or not sid:
            flash("Both book ID and student ID are required", "warning")
            db.close()
            return redirect(url_for("issue"))
            
        try:
            # Check book availability
            cur.execute("SELECT COPIES, TITLE FROM book_info WHERE ID=?", (bid,))
            book = cur.fetchone()
            
            if not book:
                flash("No such book exists", "danger")
                db.close()
                return redirect(url_for("issue"))
                
            if book["COPIES"] <= 0:
                flash(f"No copies available of '{book['TITLE']}'", "info")
                db.close()
                return redirect(url_for("issue"))
            
            # Check if student already has this book
            cur.execute("SELECT 1 FROM book_issued WHERE BOOK_ID=? AND STUDENT_ID=?", (bid, sid))
            if cur.fetchone():
                flash("This student already has this book checked out", "danger")
                db.close()
                return redirect(url_for("issue"))
            
            # Calculate dates
            today = datetime.now().date()
            issue_date = today.isoformat()
            return_date = (today + timedelta(days=7)).isoformat()  # 7 days from today
            
            # Issue the book
            cur.execute("INSERT INTO book_issued VALUES (?, ?, ?, ?)", 
                       (bid, sid, issue_date, return_date))
            cur.execute("UPDATE book_info SET COPIES = COPIES - 1 WHERE ID=?", (bid,))
            db.commit()
            
            flash(f"Book issued successfully. Due date: {return_date}", "success")
            
        except sqlite3.Error as e:
            db.rollback()
            flash(f"Database error: {str(e)}", "danger")
        finally:
            db.close()
            
        return redirect(url_for("issue"))
    
    # GET request: fetch available books (where COPIES > 0)
    cur.execute("SELECT ID, TITLE, AUTHOR, COPIES FROM book_info WHERE COPIES > 0")
    available_books = cur.fetchall()
    db.close()
    
    return render_template("issue.html", available_books=available_books)

@app.route("/return", methods=["GET","POST"])
def return_book():
    if not is_logged_in(): 
        return redirect(url_for("login"))
        
    db = get_db(DB_BOOKS)
    cur = db.cursor()
    
    if request.method == "POST":
        bid = request.form.get("book_id","").strip().capitalize()
        sid = request.form.get("student_id","").strip().capitalize()
        
        if not bid or not sid:
            flash("Both book ID and student ID are required", "warning")
            db.close()
            return redirect(url_for("return_book"))
            
        try:
            # Get the issued record
            cur.execute("SELECT ISSUE_DATE, RETURN_DATE FROM book_issued WHERE BOOK_ID=? AND STUDENT_ID=?", 
                       (bid, sid))
            record = cur.fetchone()
            
            if not record:
                flash("No such issued record found", "warning")
                db.close()
                return redirect(url_for("return_book"))
            
            # Process return
            return_date = datetime.fromisoformat(record["RETURN_DATE"]).date()
            today = datetime.now().date()
            
            # Update database
            cur.execute("DELETE FROM book_issued WHERE BOOK_ID=? AND STUDENT_ID=?", (bid, sid))
            cur.execute("UPDATE book_info SET COPIES = COPIES + 1 WHERE ID=?", (bid,))
            db.commit()
            
            # Check for late return
            if today > return_date:
                late_days = (today - return_date).days
                fine = late_days * FINE_PER_DAY
                flash(f"Book returned {late_days} day(s) late. Fine: ₹{fine}", "warning")
            else:
                flash("Book returned on time. Thank you!", "success")
                
        except sqlite3.Error as e:
            db.rollback()
            flash(f"Database error: {str(e)}", "danger")
        finally:
            db.close()
            
        return redirect(url_for("return_book"))
    
    # GET request: fetch students who currently have books
    cur.execute("""
        SELECT DISTINCT s.ID, s.NAME 
        FROM book_issued bi
        JOIN students s ON bi.STUDENT_ID = s.ID
    """)
    active_students = cur.fetchall()
    
    # Fetch books currently issued
    cur.execute("""
        SELECT DISTINCT b.ID, b.TITLE, b.AUTHOR 
        FROM book_issued bi
        JOIN book_info b ON bi.BOOK_ID = b.ID
    """)
    active_books = cur.fetchall()
    
    db.close()
    return render_template("return.html", active_students=active_students, active_books=active_books)

# ---------- Activity ----------
@app.route("/activity")
def activity():
    if not is_logged_in(): return redirect(url_for("login"))
    db = get_db(DB_BOOKS)
    cur = db.cursor()
    
    if g.user_role == 'student':
        cur.execute("""
            SELECT bi.BOOK_ID, bi.STUDENT_ID, bi.ISSUE_DATE, bi.RETURN_DATE, b.TITLE, b.AUTHOR
            FROM book_issued bi
            LEFT JOIN book_info b ON bi.BOOK_ID = b.ID
            WHERE bi.STUDENT_ID=?
        """, (g.student_id,))
        rows = cur.fetchall()
        q = None
    else:
        q = request.args.get("q","").strip().capitalize()
        if q:
            cur.execute("""
                SELECT bi.BOOK_ID, bi.STUDENT_ID, bi.ISSUE_DATE, bi.RETURN_DATE, b.TITLE, b.AUTHOR
                FROM book_issued bi
                LEFT JOIN book_info b ON bi.BOOK_ID = b.ID
                WHERE bi.BOOK_ID=? OR bi.STUDENT_ID=?
            """, (q,q))
        else:
            cur.execute("""
                SELECT bi.BOOK_ID, bi.STUDENT_ID, bi.ISSUE_DATE, bi.RETURN_DATE, b.TITLE, b.AUTHOR
                FROM book_issued bi
                LEFT JOIN book_info b ON bi.BOOK_ID = b.ID
            """)
        rows = cur.fetchall()
        
    db.close()
    return render_template("activity.html", rows=rows, q=q, today_str=datetime.now().date().isoformat())

@app.route("/activity/export")
def activity_export():
    if not is_logged_in(): return redirect(url_for("login"))
    db = get_db(DB_BOOKS)
    cur = db.cursor()
    cur.execute("SELECT * FROM book_issued")
    rows = cur.fetchall()
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(["BOOK_ID","STUDENT_ID","ISSUE_DATE","RETURN_DATE"])
    for r in rows:
        cw.writerow([r["BOOK_ID"], r["STUDENT_ID"], r["ISSUE_DATE"], r["RETURN_DATE"]])
    db.close()
    out = si.getvalue()
    return Response(out, mimetype="text/csv",
                    headers={"Content-Disposition":"attachment;filename=activity.csv"})

@app.route("/activity/clear", methods=["POST"])
def activity_clear():
    if not is_logged_in(): return redirect(url_for("login"))
    db = get_db(DB_BOOKS)
    cur = db.cursor()
    try:
        # Retrieve all active issues to restore copies
        cur.execute("SELECT BOOK_ID FROM book_issued")
        rows = cur.fetchall()
        for r in rows:
            cur.execute("UPDATE book_info SET COPIES = COPIES + 1 WHERE ID=?", (r["BOOK_ID"],))
        
        # Delete all issues
        cur.execute("DELETE FROM book_issued")
        db.commit()
        flash("All active issued book records have been cleared, and book inventory copy counts have been restored.", "success")
    except sqlite3.Error as e:
        db.rollback()
        flash(f"Database error: {str(e)}", "danger")
    finally:
        db.close()
        
    return redirect(url_for("activity"))

@app.route("/activity/delete", methods=["POST"])
def activity_delete():
    if not is_logged_in(): return redirect(url_for("login"))
    student_id = request.form.get("student_id", "").strip()
    book_id = request.form.get("book_id", "").strip()
    
    if not student_id or not book_id:
        flash("Invalid student or book identifier.", "danger")
        return redirect(url_for("activity"))
        
    db = get_db(DB_BOOKS)
    cur = db.cursor()
    try:
        # Check if record exists (case-insensitive)
        cur.execute("SELECT 1 FROM book_issued WHERE STUDENT_ID=? COLLATE NOCASE AND BOOK_ID=? COLLATE NOCASE", (student_id, book_id))
        if cur.fetchone():
            cur.execute("DELETE FROM book_issued WHERE STUDENT_ID=? COLLATE NOCASE AND BOOK_ID=? COLLATE NOCASE", (student_id, book_id))
            cur.execute("UPDATE book_info SET COPIES = COPIES + 1 WHERE ID=? COLLATE NOCASE", (book_id,))
            db.commit()
            flash("Issued record deleted successfully, and book stock restored.", "success")
        else:
            flash("Issued record not found.", "warning")
    except sqlite3.Error as e:
        db.rollback()
        flash(f"Database error: {str(e)}", "danger")
    finally:
        db.close()
        
    return redirect(url_for("activity"))

# -----------------------
# Run
# -----------------------
if __name__ == "__main__":
    app.run(debug=True)

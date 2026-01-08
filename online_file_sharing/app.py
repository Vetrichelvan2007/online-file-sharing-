from flask import *
import sqlite3
import os
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import secrets
import string
from cryptography.fernet import Fernet

app = Flask(__name__)
app.secret_key = "secretkey123"

KEY_FILE = "secret.key"

def load_key():
    if not os.path.exists(KEY_FILE):
        key = Fernet.generate_key()
        with open(KEY_FILE, "wb") as f:
            f.write(key)
    else:
        with open(KEY_FILE, "rb") as f:
            key = f.read()
    return key

ENCRYPTION_KEY = load_key()
fernet = Fernet(ENCRYPTION_KEY)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'files')

def createdb():
    conn = sqlite3.connect('online_file_sharing.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            username TEXT NOT NULL,
            password TEXT NOT NULL  
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            filepath TEXT NOT NULL,
            access_key TEXT UNIQUE NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

createdb()

def generate_access_key(length=8):
    chars = string.ascii_uppercase + string.digits
    return ''.join(secrets.choice(chars) for _ in range(length))

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    error = None

    if request.method == 'POST':
        email = request.form['email']
        username = request.form['username']
        password = request.form['password']
        confirm_password = request.form['confirmpassword']

        if password != confirm_password:
            error = "Passwords do not match!"
            return render_template('signup.html', error=error)

        hashed_password = generate_password_hash(password)

        try:
            conn = sqlite3.connect('online_file_sharing.db')
            cursor = conn.cursor()

            cursor.execute("SELECT id FROM users WHERE email = ?", (email,))
            if cursor.fetchone():
                error = "Email already registered!"
                conn.close()
                return render_template('signup.html', error=error)

            cursor.execute(
                "INSERT INTO users (email, username, password) VALUES (?, ?, ?)",
                (email, username, hashed_password)
            )

            conn.commit()
            conn.close()

            return redirect(url_for('login'))

        except Exception as e:
            print("Error:", e)
            error = "Something went wrong!"

    return render_template('signup.html', error=error)

@app.route('/', methods=['GET', 'POST'])
def login():
    error = None

    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']

        conn = sqlite3.connect('online_file_sharing.db')
        cursor = conn.cursor()

        cursor.execute(
            "SELECT password FROM users WHERE email = ?",
            (email,)
        )
        user = cursor.fetchone()
        conn.close()
        session['email'] = email
        session['password'] = password


        if user and check_password_hash(user[0], password):
            return redirect(url_for('homepage'))
        else:
            error = "Invalid Email or password!"

    return render_template('login.html', error=error)

@app.route('/homepage', methods=['GET', 'POST'])
def homepage():

    if 'email' not in session:
        return redirect(url_for('login'))

    receive_error = None

    if request.method == 'POST':

        if 'upload' in request.form:

            if 'file' not in request.files:
                return jsonify({"error": "No file selected"})

            file = request.files['file']
            if file.filename == '':
                return jsonify({"error": "No file selected"})

            os.makedirs(UPLOAD_FOLDER, exist_ok=True)

            original_name = secure_filename(file.filename)
            encrypted_name = original_name + ".enc"
            encrypted_path = os.path.join(UPLOAD_FOLDER, encrypted_name)

            file_data = file.read()
            encrypted_data = fernet.encrypt(file_data)

            with open(encrypted_path, "wb") as f:
                f.write(encrypted_data)

            access_key = generate_access_key()

            conn = sqlite3.connect('online_file_sharing.db')
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO files (filename, filepath, access_key)
                VALUES (?, ?, ?)
            """, (original_name, encrypted_path, access_key))
            conn.commit()
            conn.close()

            return jsonify({
                "success": True,
                "access_key": access_key
            })
        elif 'receive' in request.form:
            key = request.form.get('access_key')

            if not key:
                receive_error = "Access key is required!"
            else:
                conn = sqlite3.connect('online_file_sharing.db')
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT id, filename, filepath
                    FROM files
                    WHERE access_key = ?
                """, (key,))
                result = cursor.fetchone()
                conn.close()

                if result:
                    file_id, original_name, encrypted_path = result

                    with open(encrypted_path, "rb") as f:
                        encrypted_data = f.read()

                    decrypted_data = fernet.decrypt(encrypted_data)

                    temp_path = os.path.join(UPLOAD_FOLDER, "temp_" + original_name)
                    with open(temp_path, "wb") as f:
                        f.write(decrypted_data)

                    conn = sqlite3.connect('online_file_sharing.db')
                    cursor = conn.cursor()
                    cursor.execute("DELETE FROM files WHERE id = ?", (file_id,))
                    conn.commit()
                    conn.close()

                    os.remove(encrypted_path)

                    return send_file(
                        temp_path,
                        as_attachment=True,
                        download_name=original_name
                    )
                else:
                    receive_error = "Invalid access key!"

    return render_template('homepage.html', receive_error=receive_error)


if __name__ == '__main__':
    app.run(debug=True)

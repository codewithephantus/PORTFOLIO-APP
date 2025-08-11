from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, TextAreaField
from wtforms.validators import InputRequired, Length
import mysql.connector
from flask_bcrypt import Bcrypt
from functools import wraps
import bleach
import pymysql
import os

app = Flask(__name__)
from config import Config
app.config.from_object(Config)
bcrypt = Bcrypt(app)

# DB connection
def get_db_connection():
    return mysql.connector.connect(
        host=app.config['MYSQL_HOST'],
        user=app.config['MYSQL_USER'],
        password=app.config['MYSQL_PASSWORD'],
        database=app.config['MYSQL_DB']
    )

# Login required decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Login required', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# Forms
class RegisterForm(FlaskForm):
    username = StringField('Username', validators=[InputRequired(), Length(min=4, max=50)])
    password = PasswordField('Password', validators=[InputRequired(), Length(min=6)])


class LoginForm(FlaskForm):
    username = StringField('Username', validators=[InputRequired(), Length(min=4, max=50)])
    password = PasswordField('Password', validators=[InputRequired()])

class PostForm(FlaskForm):
    title = StringField('Title', validators=[InputRequired(), Length(min=1, max=255)])
    content = TextAreaField('Content', validators=[InputRequired()])

class CommentForm(FlaskForm):
    comment = TextAreaField('Comment', validators=[InputRequired(), Length(min=1, max=1000)])

# Routes
@app.route('/')
def index():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute('SELECT p.id, p.title, p.content, p.date_created, u.username FROM posts p LEFT JOIN users u ON p.author_id = u.id ORDER BY p.date_created DESC')
    posts = cursor.fetchall()
    cursor.close()
    conn.close()
    return render_template('index.html', posts=posts)

@app.route('/search')
def search():
    query = request.args.get('q', '')
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT p.id, p.title, p.content, p.date_created, u.username FROM posts p LEFT JOIN users u ON p.author_id = u.id WHERE p.title LIKE %s OR p.content LIKE %s ORDER BY p.date_created DESC", 
                   (f'%{query}%', f'%{query}%'))
    posts = cursor.fetchall()
    cursor.close()
    conn.close()
    return render_template('search_results.html', posts=posts, query=query)

@app.route('/post/<int:post_id>', methods=['GET', 'POST'])
def post(post_id):
    form = CommentForm()
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute('SELECT p.id, p.title, p.content, p.date_created, u.username FROM posts p LEFT JOIN users u ON p.author_id = u.id WHERE p.id = %s', (post_id,))
    post = cursor.fetchone()

    if not post:
        cursor.close()
        conn.close()
        flash('Post not found', 'danger')
        return redirect(url_for('index'))

    if form.validate_on_submit():
        raw_comment = form.comment.data
        safe_comment = bleach.clean(raw_comment, tags=[], strip=True)
        user_id = session.get('user_id')
        cursor.execute('INSERT INTO comments (post_id, user_id, comment) VALUES (%s, %s, %s)', 
                       (post_id, user_id, safe_comment))
        conn.commit()
        flash('Comment added!', 'success')

    # Fetch comments
    cursor.execute('SELECT c.comment, u.username FROM comments c LEFT JOIN users u ON c.user_id = u.id WHERE c.post_id = %s ORDER BY c.id DESC', (post_id,))
    comments = cursor.fetchall()

    cursor.close()
    conn.close()
    return render_template('post.html', post=post, comments=comments, form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        username = form.username.data
        password = form.password.data
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute('SELECT * FROM users WHERE username = %s', (username,))
        user = cursor.fetchone()
        cursor.close()
        conn.close()
        if user and bcrypt.check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            flash('Logged in successfully', 'success')
            return redirect(url_for('admin'))
        else:
            flash('Invalid credentials', 'danger')
    return render_template('login.html', form=form)

from werkzeug.security import generate_password_hash

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')

        connection = pymysql.connect(
            host='localhost',
            user='root',
            password='',
            database='portfolio_db',
            cursorclass=pymysql.cursors.DictCursor
        )
        cursor = connection.cursor()

        try:
            cursor.execute("INSERT INTO users (username, password_hash, role) VALUES (%s, %s, 'user')", (username, hashed_password))
            connection.commit()
            flash('Registration successful. Please log in.', 'success')
            return redirect(url_for('login'))
        except Exception as e:
            print("Error:", e)
            flash('Registration failed. Username might already exist.', 'danger')
        finally:
            cursor.close()
            connection.close()

    return render_template('register.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out', 'info')
    return redirect(url_for('index'))

@app.route('/admin', methods=['GET', 'POST'])
@login_required
def admin():
    if session.get('role') != 'admin':
        flash('Access denied', 'danger')
        return redirect(url_for('index'))

    form = PostForm()
    if form.validate_on_submit():
        title = bleach.clean(form.title.data, tags=[], strip=True)
        content = bleach.clean(form.content.data, tags=[], strip=True)
        author_id = session['user_id']
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('INSERT INTO posts (title, content, author_id) VALUES (%s, %s, %s)', (title, content, author_id))
        conn.commit()
        cursor.close()
        conn.close()
        flash('Post created!', 'success')
        return redirect(url_for('admin'))
    return render_template('admin.html', form=form)

if __name__ == '__main__':
    app.secret_key = app.config['SECRET_KEY']
    app.run(debug=True)

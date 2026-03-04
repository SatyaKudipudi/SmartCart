from flask import Flask, render_template, request, redirect, session, flash, jsonify
from flask_mail import Mail, Message
from flask import make_response
from utils.pdf_generator import generate_pdf
import sqlite3
import bcrypt
import random
import config
import os
from werkzeug.utils import secure_filename
import razorpay
import traceback
import uuid
from datetime import datetime, timedelta



app = Flask(__name__)
app.secret_key = config.SECRET_KEY

# ---------------- EMAIL CONFIGURATION ----------------
app.config['MAIL_SERVER'] = config.MAIL_SERVER
app.config['MAIL_PORT'] = config.MAIL_PORT
app.config['MAIL_USE_TLS'] = config.MAIL_USE_TLS
app.config['MAIL_USERNAME'] = config.MAIL_USERNAME
app.config['MAIL_PASSWORD'] = config.MAIL_PASSWORD

mail = Mail(app)


# ---------------- DB CONNECTION FUNCTION --------------
def get_db_connection():
    """Creates and returns a SQLite database connection.
    row factory allows column accesss using names like dict."""
    conn=sqlite3.connect("smartcart.db")
    conn.row_factory = sqlite3.Row
    return conn

# ================= UPLOAD FOLDERS =================
app.config['UPLOAD_FOLDER'] = 'static/uploads/product_images'
app.config['ADMIN_UPLOAD_FOLDER'] = 'static/uploads/admin_profiles'

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs(app.config['ADMIN_UPLOAD_FOLDER'], exist_ok=True)


# ---------------------Razorpay ---------------------------


razorpay_client = razorpay.Client(
    auth=(config.RAZORPAY_KEY_ID, config.RAZORPAY_KEY_SECRET)
)

# ---------------------------------------------------------
# ROUTE 1: ADMIN SIGNUP (SEND OTP)
# ---------------------------------------------------------
@app.route('/admin-signup', methods=['GET', 'POST'])
def admin_signup():

    # Show form
    if request.method == "GET":
        return render_template("admin/admin_signup.html")

    # POST → Process signup
    name = request.form['name']
    email = request.form['email']

    # 1️⃣ Check if admin email already exists
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT admin_id FROM admin WHERE email = ? ", (email,))
    existing_admin = cursor.fetchone()
    cursor.close()
    conn.close()

    if existing_admin:
        flash("This email is already registered. Please login instead.", "danger")
        return redirect('/admin-signup')

    # 2️⃣ Save user input temporarily in session
    session['signup_name'] = name
    session['signup_email'] = email

    # 3️⃣ Generate OTP and store in session
    otp = random.randint(100000, 999999)
    session['otp'] = otp

    # 4️⃣ Send OTP Email
    message = Message(
        subject="SmartCart Admin OTP",
        sender=config.MAIL_USERNAME,
        recipients=[email]
    )
    message.body = f"Your OTP for SmartCart Admin Registration is: {otp}"
    mail.send(message)

    flash("OTP sent to your email!", "success")
    return redirect('/verify-otp')



# ---------------------------------------------------------
# ROUTE 2: DISPLAY OTP PAGE
# ---------------------------------------------------------
@app.route('/verify-otp', methods=['GET'])
def verify_otp_get():
    return render_template("admin/verify_otp.html")



# ---------------------------------------------------------
# ROUTE 3: VERIFY OTP + SAVE ADMIN
# ---------------------------------------------------------
@app.route('/verify-otp', methods=['POST'])
def verify_otp_post():
    
    # User submitted OTP + Password
    user_otp = request.form['otp']
    password = request.form['password']

    # Compare OTP
    if str(session.get('otp')) != str(user_otp):
        flash("Invalid OTP. Try again!", "danger")
        return redirect('/verify-otp')

    # Hash password using bcrypt
    hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

    # Insert admin into database
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO admin (name, email, password) VALUES (?, ?, ?)",
        (session['signup_name'], session['signup_email'], hashed_password)
    )
    conn.commit()
    cursor.close()
    conn.close()

    # Clear temporary session data
    session.pop('otp', None)
    session.pop('signup_name', None)
    session.pop('signup_email', None)

    flash("Admin Registered Successfully!", "success")
    return redirect('/admin-login')

# =================================================================
# ROUTE 4: ADMIN LOGIN PAGE (GET + POST)
# =================================================================

@app.route('/admin-login', methods=['GET', 'POST'])
def admin_login():

    # If already logged in
    if 'admin_id' in session:
        return redirect('/admin-dashboard')

    if request.method == 'POST':

        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')

        if not email or not password:
            flash("All fields are required!", "danger")
            return redirect('/admin-login')

        conn = get_db_connection()
        admin = conn.execute(
            "SELECT * FROM admin WHERE email = ?",
            (email,)
        ).fetchone()
        conn.close()

        if not admin:
            flash("Email not found!", "danger")
            return redirect('/admin-login')

        # 🔥 STATUS CHECK (IMPORTANT)
        if admin['status'] != 'Approved':
            flash("Your account is not approved yet!", "danger")
            return redirect('/admin-login')

        if admin['is_active'] != 1:
            flash("Your account is inactive!", "danger")
            return redirect('/admin-login')

        stored_password = admin['password']

        if isinstance(stored_password, str):
            stored_password = stored_password.encode('utf-8')

        if not bcrypt.checkpw(password.encode('utf-8'), stored_password):
            flash("Incorrect password!", "danger")
            return redirect('/admin-login')

        # ✅ Set session
        session['admin_id'] = admin['admin_id']
        session['admin_name'] = admin['name']
        session['admin_email'] = admin['email']

        flash("Login successful!", "success")
        return redirect('/admin-dashboard')

    return render_template("admin/admin_login.html")

#--------------forgot password -------------------------

@app.route('/admin-forgot-password', methods=['GET', 'POST'])
def admin_forgot_password():

    if request.method == 'GET':
        return render_template("admin/admin_forgot_password.html")

    email = request.form['email']

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM admin WHERE email=?", (email,))
    admin = cursor.fetchone()

    if not admin:
        flash("Email not found!", "danger")
        return redirect('/admin-forgot-password')

    token = str(uuid.uuid4())
    expiry = datetime.now() + timedelta(minutes=15)

    cursor.execute("""
        UPDATE admin
        SET reset_token=?, token_expiry=?
        WHERE email=?
    """, (token, expiry, email))

    conn.commit()
    cursor.close()
    conn.close()

    reset_link = f"http://127.0.0.1:5000/admin-reset-password/{token}"

    msg = Message(
        subject="Admin Password Reset",
        sender=config.MAIL_USERNAME,
        recipients=[email]
    )

    msg.body = f"""
    Click below to reset your password:
    {reset_link}

    This link expires in 15 minutes.
    """

    mail.send(msg)

    flash("Reset link sent!", "success")
    return redirect('/admin-login')

#----------------------reset password -------------------------------

@app.route('/admin-reset-password/<token>', methods=['GET', 'POST'])
def admin_reset_password(token):

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT * FROM admin
        WHERE reset_token=? AND token_expiry > ?
    """, (token, datetime.now()))

    admin = cursor.fetchone()

    if not admin:
        flash("Invalid or expired link!", "danger")
        return redirect('/admin-login')

    if request.method == 'POST':
        new_password = request.form['password']
        hashed = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt())

        cursor.execute("""
            UPDATE admin
            SET password=?, reset_token=NULL, token_expiry=NULL
            WHERE admin_id=?
        """, (hashed, admin['admin_id']))

        conn.commit()
        cursor.close()
        conn.close()

        flash("Password reset successful!", "success")
        return redirect('/admin-login')

    return render_template("admin/admin_reset_password.html")



# =================================================================
# ROUTE 5: ADMIN DASHBOARD (PROTECTED ROUTE)
# =================================================================

@app.route('/admin-dashboard')
def admin_dashboard():

    if 'admin_id' not in session:
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()
    admin_id = session['admin_id']

    # Total Products
    cursor.execute("""
        SELECT COUNT(*)
        FROM products
        WHERE owner_id = ?
        AND owner_role = 'admin'
    """, (admin_id,))
    total_products = cursor.fetchone()[0]

    # Total Orders
    cursor.execute("""
        SELECT COUNT(DISTINCT oi.order_id)
        FROM order_items oi
        JOIN products p ON oi.product_id = p.product_id
        WHERE p.owner_id = ?
        AND p.owner_role = 'admin'
    """, (admin_id,))
    total_orders = cursor.fetchone()[0]

    # Total Revenue
    cursor.execute("""
        SELECT COALESCE(SUM(oi.quantity * oi.price), 0)
        FROM order_items oi
        JOIN products p ON oi.product_id = p.product_id
        JOIN orders o ON oi.order_id = o.order_id
        WHERE p.owner_id = ?
        AND p.owner_role = 'admin'
        AND o.payment_status = 'paid'
    """, (admin_id,))
    total_revenue = cursor.fetchone()[0]

    # Recent Products
    cursor.execute("""
        SELECT *
        FROM products
        WHERE owner_id = ?
        AND owner_role = 'admin'
        ORDER BY product_id DESC
        LIMIT 6
    """, (admin_id,))
    recent_products = cursor.fetchall()

    conn.close()

    return render_template(
        "admin/dashboard.html",
        total_products=total_products,
        total_orders=total_orders,
        total_revenue=total_revenue,
        recent_products=recent_products,
        admin_name=session['admin_name']
    )

#----------------------------------Admin Toggle Product  --------------------------------------

@app.route('/admin/toggle-product/<int:product_id>')
def admin_toggle_product(product_id):

    if 'admin_id' not in session:
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    # Get product info
    cursor.execute("""
        SELECT stock, is_active
        FROM products
        WHERE product_id = ?
        AND owner_id = ?
        AND owner_role = 'admin'
    """, (product_id, session['admin_id']))

    product = cursor.fetchone()

    if product:
        stock, is_active = product

        # ❌ Prevent enabling if stock is 0
        if stock == 0 and is_active == 0:
            conn.close()
            return redirect('/admin-dashboard')

        # Toggle
        cursor.execute("""
            UPDATE products
            SET is_active = CASE
                WHEN is_active = 1 THEN 0
                ELSE 1
            END
            WHERE product_id = ?
        """, (product_id,))

        conn.commit()

    conn.close()
    return redirect('/admin-dashboard')


#--------------------------------------- Admin Edit Product -------------------------------------------



@app.route('/admin/edit-product/<int:product_id>', methods=['GET', 'POST'])
def admin_edit_product(product_id):

    if 'admin_id' not in session:
        return {"error": "Unauthorized"}, 403

    conn = get_db_connection()
    cursor = conn.cursor()

    # 🔹 Fetch product
    cursor.execute("""
        SELECT *
        FROM products
        WHERE product_id = ?
        AND owner_id = ?
        AND owner_role = 'admin'
    """, (product_id, session['admin_id']))

    product = cursor.fetchone()

    if not product:
        return {"error": "Unauthorized"}, 403

    if request.method == 'POST':

        name = request.form['name']
        description = request.form['description']
        category = request.form['category']
        price = request.form['price']
        stock = request.form['stock']

        is_active = 0 if int(stock) == 0 else 1

        cursor.execute("""
            UPDATE products
            SET name=?, description=?, category=?, price=?, stock=?, is_active=?
            WHERE product_id=?
        """, (name, description, category, price, stock, is_active, product_id))

        conn.commit()

        return {"success": True, "message": "Product updated successfully!"}

    # 🔥 Revenue calculation
    cursor.execute("""
        SELECT COALESCE(SUM(oi.quantity * oi.price), 0)
        FROM order_items oi
        JOIN orders o ON oi.order_id = o.order_id
        WHERE oi.product_id = ?
        AND o.payment_status = 'paid'
    """, (product_id,))

    revenue = cursor.fetchone()[0]

    conn.close()

    return render_template(
        "admin/edit_product.html",
        product=product,
        revenue=revenue
    )

# =================================================================
# ROUTE 6: ADMIN LOGOUT
# =================================================================
@app.route('/admin-logout')
def admin_logout():

    session.clear()

    flash("Logged out successfully.", "success")
    return redirect('/admin-login')


# ------------------- IMAGE UPLOAD PATH -------------------


UPLOAD_FOLDER = 'static/uploads/product_images'
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER



# =================================================================
# ROUTE 7: SHOW ADD PRODUCT PAGE (Protected Route)
# =================================================================

@app.route('/admin/add-item', methods=['GET'])
def add_item_page():

    # Only logged-in admin can access
    if 'admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/admin-login')

    return render_template("admin/add_item.html")



# =================================================================
# ROUTE 8: ADD PRODUCT INTO DATABASE
# =================================================================
 
@app.route('/admin/add-item', methods=['POST'])
def add_item():

    if 'admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/admin-login')

    # 1️⃣ Get form data safely
    name = request.form.get('name', '').strip()
    description = request.form.get('description', '').strip()
    category = request.form.get('category', '').strip()

    # 🔒 Validate price & stock
    try:
        price = float(request.form.get('price', 0))
        stock = int(request.form.get('stock', 0))

        if price < 0 or stock < 0:
            raise ValueError

    except:
        flash("Invalid price or stock value!", "danger")
        return redirect('/admin/add-item')

    image_file = request.files.get('image')

    if not image_file or image_file.filename == "":
        flash("Please upload a product image!", "danger")
        return redirect('/admin/add-item')

    # 🔒 Secure filename
    filename = secure_filename(image_file.filename)

    # Optional: prevent duplicate filenames
    unique_name = f"{uuid.uuid4().hex}_{filename}"
    image_path = os.path.join(app.config['UPLOAD_FOLDER'], unique_name)

    image_file.save(image_path)

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO products 
        (owner_id, owner_role, name, description, category, price, stock, image)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        session['admin_id'],
        'admin',
        name,
        description,
        category,
        price,
        stock,
        unique_name
    ))

    conn.commit()
    conn.close()

    flash("Product added successfully!", "success")
    return redirect('/admin/add-item')

# =================================================================
# ROUTE 9: DISPLAY ALL PRODUCTS (Admin)
# =================================================================
@app.route('/admin/item-list')
def item_list():

    if 'admin_id' not in session:
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    admin_id = session['admin_id']

    cursor.execute("""
        SELECT *
        FROM products
        WHERE owner_id = ?
        AND owner_role = 'admin'
        ORDER BY created_at DESC
    """, (admin_id,))

    products = cursor.fetchall()
    conn.close()

    return render_template(
        "admin/item_list.html",
        products=products
    )

#=================================================================
# ROUTE 10: VIEW SINGLE PRODUCT DETAILS
# =================================================================
@app.route('/admin/view-item/<int:item_id>')
def view_item(item_id):

    if 'admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT *
        FROM products
        WHERE product_id = ?
        AND owner_id = ?
        AND owner_role = 'admin'
    """, (item_id, session['admin_id']))

    product = cursor.fetchone()

    conn.close()

    if not product:
        flash("Product not found or access denied!", "danger")
        return redirect('/admin/item-list')

    return render_template("admin/view_item.html", product=product)

# =================================================================
# ROUTE 11: SHOW UPDATE FORM WITH EXISTING DATA
# =================================================================
@app.route('/admin/update-item/<int:item_id>', methods=['GET', 'POST'])
def update_item(item_id):

    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    # 🔒 Fetch product belonging to this admin
    cursor.execute("""
        SELECT *
        FROM products
        WHERE product_id = ?
        AND owner_id = ?
        AND owner_role = 'admin'
    """, (item_id, session['admin_id']))

    product = cursor.fetchone()

    if not product:
        conn.close()
        flash("Product not found or access denied!", "danger")
        return redirect('/admin/item-list')

    if request.method == 'POST':

        name = request.form.get('name', '').strip()
        description = request.form.get('description', '').strip()
        category = request.form.get('category', '').strip()

        # 🔒 Validate price and stock
        try:
            price = float(request.form.get('price', 0))
            stock = int(request.form.get('stock', 0))

            if price < 0 or stock < 0:
                raise ValueError

        except:
            conn.close()
            flash("Invalid price or stock value!", "danger")
            return redirect(request.url)

        image = product['image']  # keep old image by default

        file = request.files.get('image')

        if file and file.filename != "":
            filename = secure_filename(file.filename)
            unique_name = f"{uuid.uuid4().hex}_{filename}"
            image_path = os.path.join(app.config['UPLOAD_FOLDER'], unique_name)

            file.save(image_path)

            # 🔥 Delete old image
            old_image_path = os.path.join(app.config['UPLOAD_FOLDER'], product['image'])
            if os.path.exists(old_image_path):
                os.remove(old_image_path)

            image = unique_name

        # Optional: auto disable if stock = 0
        is_active = 0 if stock == 0 else 1

        cursor.execute("""
            UPDATE products
            SET name=?, description=?, category=?, price=?, stock=?, image=?, is_active=?
            WHERE product_id=?
            AND owner_id=?
            AND owner_role='admin'
        """, (
            name, description, category,
            price, stock, image, is_active,
            item_id, session['admin_id']
        ))

        conn.commit()
        conn.close()

        flash("Product updated successfully!", "success")
        return redirect('/admin/item-list')

    conn.close()
    return render_template("admin/update_item.html", product=product)


# =================================================================
#  ROUTE:13  DELETE PRODUCT (DELETE DB ROW + DELETE IMAGE FILE)
# =================================================================

@app.route('/admin/delete-item/<int:item_id>')
def delete_item(item_id):

    if 'admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT image FROM products
        WHERE product_id=?
        AND owner_id=?
        AND owner_role='admin'
    """, (item_id, session['admin_id']))

    product = cursor.fetchone()

    if not product:
        flash("Product not found or access denied!", "danger")
        conn.close()
        return redirect('/admin/item-list')

    image_name = product['image']

    image_path = os.path.join(app.config['UPLOAD_FOLDER'], image_name)
    if os.path.exists(image_path):
        os.remove(image_path)

    cursor.execute("""
        DELETE FROM products
        WHERE product_id=?
        AND owner_id=?
        AND owner_role='admin'
    """, (item_id, session['admin_id']))

    conn.commit()
    conn.close()

    flash("Product deleted successfully!", "success")
    return redirect('/admin/item-list')

# =================================================================
# ROUTE 14: SHOW ADMIN PROFILE DATA
# =================================================================


@app.route('/admin/profile', methods=['GET'])
def admin_profile():

    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    admin_id = session['admin_id']

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM admin WHERE admin_id = ?", (admin_id,))
    admin = cursor.fetchone()

    cursor.close()
    conn.close()

    return render_template("admin/admin_profile.html", admin=admin)

#🟦 Route 2: Update Admin Profile (POST)
#This route updates name + email + password (optional) + image (optional).
# =================================================================
# ROUTE 15: UPDATE ADMIN PROFILE (NAME, EMAIL, PASSWORD, IMAGE)
# =================================================================


@app.route('/admin/profile', methods=['POST'])
def admin_profile_update():

    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    admin_id = session['admin_id']

    # 1️⃣ Get form data
    name = request.form['name']
    email = request.form['email']
    new_password = request.form['password']
    new_image = request.files['profile_image']

    conn = get_db_connection()
    cursor = conn.cursor()

    # 2️⃣ Fetch old admin data
    cursor.execute("SELECT * FROM admin WHERE admin_id = ?", (admin_id,))
    admin = cursor.fetchone()

    old_image_name = admin['profile_image']

    # 3️⃣ Update password only if entered
    if new_password:
        hashed_password = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt())
    else:
        hashed_password = admin['password']  # keep old password

    # 4️⃣ Process new profile image if uploaded
    if new_image and new_image.filename != "":
        
       
        new_filename = secure_filename(new_image.filename)

        # Save new image
        image_path = os.path.join(app.config['ADMIN_UPLOAD_FOLDER'], new_filename)
        new_image.save(image_path)

        # Delete old image
        if old_image_name:
            old_image_path = os.path.join(app.config['ADMIN_UPLOAD_FOLDER'], old_image_name)
            if os.path.exists(old_image_path):
                os.remove(old_image_path)

        final_image_name = new_filename
    else:
        final_image_name = old_image_name

    # 5️⃣ Update database
    cursor.execute("""
        UPDATE admin
        SET name=?, email=?, password=?, profile_image=?
        WHERE admin_id=?
    """, (name, email, hashed_password, final_image_name, admin_id))

    conn.commit()
    cursor.close()
    conn.close()

    # Update session name for UI consistency
    session['admin_name'] = name  
    session['admin_email'] = email

    flash("Profile updated successfully!", "success")
    return redirect('/admin/profile')

#---------------------------Admin orders show---------------------------------
@app.route('/admin/orders')
def admin_orders():

    if 'admin_id' not in session:
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()
    admin_id = session['admin_id']

    # 🔥 Fetch orders belonging to this admin's products
    cursor.execute("""
        SELECT DISTINCT
            o.order_id,
            o.amount,
            o.payment_status,
            o.order_status,
            o.created_at
        FROM orders o
        JOIN order_items oi ON o.order_id = oi.order_id
        JOIN products p ON oi.product_id = p.product_id
        WHERE p.owner_id = ?
        AND p.owner_role = 'admin'
        ORDER BY o.created_at DESC
    """, (admin_id,))

    orders = cursor.fetchall()

    # 🔹 Analytics
    total_orders = len(orders)
    total_revenue = 0
    pending_orders = 0
    delivered_orders = 0

    for order in orders:
        total_revenue += order['amount']

        if order['payment_status'] != 'paid':
            pending_orders += 1

        if order['order_status'] == 'Delivered':
            delivered_orders += 1

    conn.close()

    return render_template(
        "admin/admin_orders.html",
        orders=orders,
        total_orders=total_orders,
        total_revenue=total_revenue,
        pending_orders=pending_orders,
        delivered_orders=delivered_orders
    )

#---------------------------------orders status -----------------------------------

@app.route('/admin/update-order-status/<int:order_id>', methods=['POST'])
def update_order_status(order_id):

    if 'admin_id' not in session:
        return redirect('/admin-login')

    new_status = request.form['status']
    admin_id = session['admin_id']

    conn = get_db_connection()
    cursor = conn.cursor()

    # 🔐 Only update if order belongs to this admin's products
    cursor.execute("""
        SELECT o.order_id
        FROM orders o
        JOIN order_items oi ON o.order_id = oi.order_id
        JOIN products p ON oi.product_id = p.product_id
        WHERE o.order_id = ?
        AND p.owner_id = ?
        AND p.owner_role = 'admin'
    """, (order_id, admin_id))

    order = cursor.fetchone()

    if not order:
        conn.close()
        flash("Unauthorized action!", "danger")
        return redirect('/admin/orders')

    cursor.execute("""
        UPDATE orders
        SET order_status = ?
        WHERE order_id = ?
    """, (new_status, order_id))

    conn.commit()
    conn.close()

    flash("Order status updated!", "success")
    return redirect('/admin/orders')


# ================= ADMIN ORDER DETAILS =================

@app.route('/admin/order/<int:order_id>')
def admin_order_details(order_id):

    if 'admin_id' not in session:
        return redirect('/admin-login')

    admin_id = session['admin_id']

    conn = get_db_connection()
    cursor = conn.cursor()

    # 🔹 Fetch order basic info (ONLY if belongs to this admin)
    cursor.execute("""
        SELECT DISTINCT
            o.order_id,
            o.amount,
            o.payment_status,
            o.order_status,
            o.created_at,
            u.name AS customer_name,
            u.email AS customer_email
        FROM orders o
        JOIN users u ON o.user_id = u.user_id
        JOIN order_items oi ON o.order_id = oi.order_id
        JOIN products p ON oi.product_id = p.product_id
        WHERE o.order_id = ?
        AND p.owner_id = ?
        AND p.owner_role = 'admin'
    """, (order_id, admin_id))

    order = cursor.fetchone()

    if not order:
        conn.close()
        flash("Unauthorized or Order Not Found!", "danger")
        return redirect('/admin/orders')

    # 🔹 Fetch items
    cursor.execute("""
        SELECT
            oi.product_name,
            oi.quantity,
            oi.price,
            (oi.quantity * oi.price) AS item_total
        FROM order_items oi
        JOIN products p ON oi.product_id = p.product_id
        WHERE oi.order_id = ?
        AND p.owner_id = ?
        AND p.owner_role = 'admin'
    """, (order_id, admin_id))

    items = cursor.fetchall()

    conn.close()

    return render_template(
        "admin/admin_order_details.html",
        order=order,
        items=items,
        admin_name=session['admin_name']
    )




# =================================================================
# ROUTE:16 USER REGISTRATION
# =================================================================
@app.route('/user-register', methods=['GET', 'POST'])
def user_register():

    if request.method == 'GET':
        return render_template("user/user_register.html")

    name = request.form['name']
    email = request.form['email']
    password = request.form['password']

    # Check if user already exists
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM users WHERE email=?", (email,))
    existing_user = cursor.fetchone()

    if existing_user:
        flash("Email already registered! Please login.", "danger")
        return redirect('/user-register')

    # Hash password
    hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

    # Insert new user
    cursor.execute(
        "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
        (name, email, hashed_password)
    )
    conn.commit()

    cursor.close()
    conn.close()

    flash("Registration successful! Please login.", "success")
    return redirect('/user-login')

# =================================================================
# ROUTE:17 USER LOGIN
# =================================================================
@app.route('/user-login', methods=['GET', 'POST'])
def user_login():

    if request.method == 'GET':
        return render_template("user/user_login.html")

    email = request.form['email']
    password = request.form['password']

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM users WHERE email=?", (email,))
    user = cursor.fetchone()

    cursor.close()
    conn.close()

    if not user:
        flash("Email not found! Please register.", "danger")
        return redirect('/user-login')

    # Verify password
    if not bcrypt.checkpw(password.encode('utf-8'), user['password']):
        flash("Incorrect password!", "danger")
        return redirect('/user-login')

    # Create user session
    session['user_id'] = user['user_id']
    session['user_name'] = user['name']
    session['user_email'] = user['email']

    flash("Login successful!", "success")
    return redirect('/user-dashboard')

#-----------------user forgot password -----------------------------

@app.route('/user-forgot-password', methods=['GET', 'POST'])
def user_forgot_password():

    if request.method == 'GET':
        return render_template("user/user_forgot_password.html")

    email = request.form['email']

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM users WHERE email=?", (email,))
    user = cursor.fetchone()

    if not user:
        flash("Email not found!", "danger")
        return redirect('/user-forgot-password')

    token = str(uuid.uuid4())
    expiry = datetime.now() + timedelta(minutes=15)

    cursor.execute("""
        UPDATE users
        SET reset_token=?, token_expiry=?
        WHERE email=?
    """, (token, expiry, email))

    conn.commit()
    cursor.close()
    conn.close()

    reset_link = f"http://127.0.0.1:5000/user-reset-password/{token}"

    msg = Message(
        subject="SmartCart Password Reset",
        sender=config.MAIL_USERNAME,
        recipients=[email]
    )

    msg.body = f"""
    Click below to reset your password:
    {reset_link}

    This link expires in 15 minutes.
    """

    mail.send(msg)

    flash("Reset link sent to your email!", "success")
    return redirect('/user-login')

#---------------------------- User Reset Password ----------------------------
@app.route('/user-reset-password/<token>', methods=['GET', 'POST'])
def user_reset_password(token):

    conn = get_db_connection()
    cursor = conn.cursor()

    # 🔐 Check token validity
    cursor.execute("""
        SELECT * FROM users
        WHERE reset_token = ?
        AND token_expiry > ?
    """, (token, datetime.now()))

    user = cursor.fetchone()

    if not user:
        conn.close()
        flash("Invalid or expired link!", "danger")
        return redirect('/user-login')

    if request.method == 'POST':

        new_password = request.form.get('password', '').strip()

        # 🚨 Validate password
        if not new_password:
            flash("Password cannot be empty!", "danger")
            conn.close()
            return redirect(request.url)

        # 🔒 Hash password
        hashed = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt())

        cursor.execute("""
            UPDATE users
            SET password = ?, reset_token = NULL, token_expiry = NULL
            WHERE user_id = ?
        """, (hashed, user['user_id']))

        conn.commit()
        conn.close()

        flash("Password reset successful!", "success")
        return redirect('/user-login')

    conn.close()
    return render_template("user/user_reset_password.html")

# =================================================================
# ROUTE:18 USER DASHBOARD
# =================================================================


@app.route('/user-dashboard')
def user_dashboard():

    # 🔒 Login Check
    if 'user_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/user-login')

    user_id = session['user_id']

    # 🛒 Cart Count
    cart = session.get('cart', {})
    cart_count = sum(item['quantity'] for item in cart.values())

    # 🔎 Search
    search = request.args.get('search', '')
    search_term = '%' + search + '%'

    # 🗄 Database Connection
    conn = sqlite3.connect('smartcart.db')
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    # ❤️ Wishlist Count (Header Badge)
    cursor.execute("""
        SELECT COUNT(*) FROM wishlist
        WHERE user_id = ?
    """,(user_id,))
    wishlist_count = cursor.fetchone()[0]

    # 🔥 Fetch Products + Rating + Wishlist + Search
    cursor.execute("""
        SELECT 
            p.*,

            -- ⭐ Average Rating
            IFNULL(AVG(r.rating),0) AS avg_rating,

            -- ❤️ Wishlist Check
            EXISTS(
                SELECT 1 FROM wishlist w
                WHERE w.product_id = p.product_id
                AND w.user_id = ?
            ) AS is_wishlisted

        FROM products p

        LEFT JOIN product_ratings r
        ON p.product_id = r.product_id

        WHERE p.name LIKE ?

        GROUP BY p.product_id

        ORDER BY p.created_at DESC
    """, (user_id, search_term))

    products = cursor.fetchall()

    conn.close()

    return render_template(
        "user/user_home.html",
        user_name=session['user_name'],
        cart_count=cart_count,
        wishlist_count=wishlist_count,
        products=products,
        search=search
    )



#-----------------------------------------------------user Profile ------------------------------------------------



@app.route('/user/profile', methods=['GET', 'POST'])
def user_profile():

    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    if request.method == 'POST':
        name = request.form['name']
        email = request.form['email']
        new_image = request.files['profile_image']

        # Get old user data
        cursor.execute("SELECT * FROM users WHERE user_id=?", (session['user_id'],))
        user = cursor.fetchone()

        old_image = user['profile_image']

        # Handle image upload
        if new_image and new_image.filename != "":
            filename = secure_filename(new_image.filename)

            upload_folder = "static/uploads/user_profiles"
            os.makedirs(upload_folder, exist_ok=True)

            image_path = os.path.join(upload_folder, filename)
            new_image.save(image_path)

            # delete old image
            if old_image:
                old_path = os.path.join(upload_folder, old_image)
                if os.path.exists(old_path):
                    os.remove(old_path)

            final_image = filename
        else:
            final_image = old_image

        # Update DB including image
        cursor.execute("""
            UPDATE users
            SET name=?, email=?, profile_image=?
            WHERE user_id=?
        """, (name, email, final_image, session['user_id']))

        conn.commit()

        session['user_name'] = name
        session['user_email'] = email

        flash("Profile updated successfully!", "success")
        return redirect('/user/profile')

    # GET request
    cursor.execute("SELECT * FROM users WHERE user_id=?", (session['user_id'],))
    user = cursor.fetchone()

    cursor.close()
    conn.close()

    return render_template("user/user_profile.html", user=user)



# =================================================================
# ROUTE:19  USER LOGOUT
# =================================================================
@app.route('/user-logout')
def user_logout():
    
    session.pop('user_id', None)
    session.pop('user_name', None)
    session.pop('user_email', None)

    flash("Logged out successfully!", "success")
    return redirect('/user-login')

# =================================================================
# ROUTE:20 USER PRODUCT LISTING (SEARCH + FILTER)
# =================================================================
@app.route('/user/products')
def user_products():

    # Optional: restrict only logged-in users
    if 'user_id' not in session:
        flash("Please login to view products!", "danger")
        return redirect('/user-login')

    search = request.args.get('search', '')
    category_filter = request.args.get('category', '')

    conn = get_db_connection()
    cursor = conn.cursor()

    # Fetch categories for filter dropdown
    cursor.execute("SELECT DISTINCT category FROM products")
    categories = cursor.fetchall()

    # Build dynamic SQL
    query = "SELECT * FROM products WHERE 1=1"
    params = []

    if search:
        query += " AND name LIKE ?"
        params.append("%" + search + "%")

    if category_filter:
        query += " AND category = ?"
        params.append(category_filter)

    cursor.execute(query, params)
    products = cursor.fetchall()

    cursor.close()
    conn.close()

      # ✅ Cart count calculation
    cart = session.get('cart', {})
    cart_count = sum(item['quantity'] for item in cart.values())


    return render_template(
        "user/user_products.html",
        products=products,
        categories=categories,
        cart_count=cart_count
    )

# =================================================================
# ROUTE:21 USER PRODUCT DETAILS PAGE
# =================================================================
@app.route('/user/product/<int:product_id>')
def user_product_details(product_id):

    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM products WHERE product_id = ?", (product_id,))
    product = cursor.fetchone()

    cursor.close()
    conn.close()

    

    if not product:
        flash("Product not found!", "danger")
        return redirect('/user/products')

    return render_template("user/product_details.html", product=product)


# =================================================================
# Route :22 ADD ITEM TO CART
# =================================================================

@app.route('/user/add-to-cart/<int:product_id>', methods=['POST'])
def add_to_cart(product_id):

    if 'user_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/user-login')

    if 'cart' not in session:
        session['cart'] = {}

    cart = session['cart']

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM products WHERE product_id=?", (product_id,))
    product = cursor.fetchone()
    conn.close()

    if not product:
        flash("Product not found!", "danger")
        return redirect('/user/products')

    # 🚨 Check if product is active
    if product['is_active'] == 0:
        flash("This product is currently unavailable.", "danger")
        return redirect('/user/products')

    # 🚨 Check stock
    available_stock = product['stock']

    if available_stock <= 0:
        flash("Product out of stock!", "danger")
        return redirect('/user/products')

    pid = str(product_id)

    current_quantity = cart.get(pid, {}).get('quantity', 0)

    # 🚨 Prevent exceeding stock
    if current_quantity >= available_stock:
        flash("Cannot add more than available stock!", "danger")
        return redirect(request.referrer or '/user/products')

    # ✅ Add to cart safely
    if pid in cart:
        cart[pid]['quantity'] += 1
    else:
        cart[pid] = {
            'product_id': product_id,
            'name': product['name'],
            'price': float(product['price']),
            'image': product['image'],
            'quantity': 1
        }

    session['cart'] = cart
    session.modified = True

    flash("Item added to cart!", "success")
    return redirect(request.referrer or '/user/products')


# =================================================================
# Route : 23 VIEW CART PAGE
# =================================================================
@app.route('/user/cart')
def view_cart():

    if 'user_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/user-login')

    cart = session.get('cart', {})

    # Calculate total
    grand_total = sum(item['price'] * item['quantity'] for item in cart.values())

    return render_template("user/cart.html", cart=cart, grand_total=grand_total)


# =================================================================
# Route : 24 INCREASE QUANTITY
# =================================================================
@app.route('/user/cart/increase/<pid>')
def increase_quantity(pid):

    cart = session.get('cart', {})

    if pid in cart:
        cart[pid]['quantity'] += 1

    session['cart'] = cart
    return redirect('/user/cart')

# =================================================================
#Route: 25 DECREASE QUANTITY
# =================================================================
@app.route('/user/cart/decrease/<pid>')
def decrease_quantity(pid):

    cart = session.get('cart', {})

    if pid in cart:
        cart[pid]['quantity'] -= 1

        # If quantity becomes 0 → remove item
        if cart[pid]['quantity'] <= 0:
            cart.pop(pid)

    session['cart'] = cart
    return redirect('/user/cart')



# =================================================================
# Route: 26 REMOVE ITEM
# =================================================================
@app.route('/user/cart/remove/<pid>')
def remove_from_cart(pid):

    cart = session.get('cart', {})

    if pid in cart:
        cart.pop(pid)

    session['cart'] = cart

    flash("Item removed!", "success")
    return redirect('/user/cart')

#-------------------------------------------------------Wishlist-----------------------------------

@app.route('/toggle-wishlist/<int:product_id>', methods=['POST'])
def toggle_wishlist(product_id):

    if 'user_id' not in session:
        return redirect('/user-login')

    user_id = session['user_id']

    conn = sqlite3.connect('smartcart.db')
    cursor = conn.cursor()

    # Check if already in wishlist
    cursor.execute(
        "SELECT * FROM wishlist WHERE user_id=? AND product_id=?",
        (user_id, product_id)
    )

    item = cursor.fetchone()

    if item:
        # Remove from wishlist
        cursor.execute(
            "DELETE FROM wishlist WHERE user_id=? AND product_id=?",
            (user_id, product_id)
        )
    else:
        # Add to wishlist
        cursor.execute(
            "INSERT INTO wishlist(user_id,product_id) VALUES(?,?)",
            (user_id, product_id)
        )

    conn.commit()
    conn.close()

    return redirect('/user-dashboard')


#---------------------------------------User wishlist products---------------------------

@app.route('/user/wishlist')
def user_wishlist():

    # Login check
    if 'user_id' not in session:
        return redirect('/user-login')

    user_id = session['user_id']

    # Cart count
    cart = session.get('cart', {})
    cart_count = sum(item['quantity'] for item in cart.values())

    conn = sqlite3.connect('smartcart.db')
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    # Wishlist products
    cursor.execute("""
        SELECT p.*
        FROM wishlist w
        JOIN products p ON w.product_id = p.product_id
        WHERE w.user_id = ?
    """,(user_id,))

    products = cursor.fetchall()

    # Wishlist count (header badge)
    cursor.execute("""
        SELECT COUNT(*) FROM wishlist
        WHERE user_id = ?
    """,(user_id,))

    wishlist_count = cursor.fetchone()[0]

    conn.close()

    return render_template(
        "user/wishlist.html",
        products=products,
        cart_count=cart_count,
        wishlist_count=wishlist_count,
        user_name=session['user_name']
    )


# ================= USER ADDRESSES =================

@app.route('/user/addresses', methods=['GET', 'POST'])
def user_addresses():

    if 'user_id' not in session:
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    # 🔥 Add Address
    if request.method == 'POST':
        cursor.execute("""
            INSERT INTO addresses
            (user_id, full_name, phone, house, area, city, state, pincode)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            session['user_id'],
            request.form['full_name'],
            request.form['phone'],
            request.form['house'],
            request.form['area'],
            request.form['city'],
            request.form['state'],
            request.form['pincode']
        ))

        conn.commit()
        flash("Address added successfully!", "success")

    # 🔥 Fetch All Addresses
    cursor.execute("""
        SELECT * FROM addresses
        WHERE user_id=?
        ORDER BY address_id DESC
    """, (session['user_id'],))

    addresses = cursor.fetchall()

    conn.close()

    return render_template("user/addresses.html", addresses=addresses)


@app.route('/user/use-address/<int:address_id>')
def use_address(address_id):

    if 'user_id' not in session:
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT address_id FROM addresses
        WHERE address_id=? AND user_id=?
    """, (address_id, session['user_id']))

    address = cursor.fetchone()
    conn.close()

    if not address:
        flash("Invalid address!", "danger")
        return redirect('/user/addresses')

    # ✅ Save in session
    session['selected_address_id'] = address_id

    return redirect('/user/pay')

#--------------------------------------Delete Address ------------------------------------------

@app.route('/user/delete-address/<int:address_id>')
def delete_address(address_id):

    if 'user_id' not in session:
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        DELETE FROM addresses
        WHERE address_id=? AND user_id=?
    """, (address_id, session['user_id']))

    conn.commit()
    conn.close()

    flash("Address deleted successfully!", "success")
    return redirect('/user/addresses')

#-------------------------------------------User Checkout---------------------------------------------
@app.route('/user/checkout', methods=['GET', 'POST'])
def user_checkout():

    if 'user_id' not in session:
        return redirect('/user-login')

    cart = session.get('cart', {})
    if not cart:
        flash("Cart is empty!", "danger")
        return redirect('/user/products')

    conn = get_db_connection()
    cursor = conn.cursor()

    if request.method == 'POST':
        address_id = request.form.get('address_id')

        if not address_id:
            flash("Please select address!", "danger")
            return redirect('/user/checkout')

        session['selected_address_id'] = address_id
        conn.close()
        return redirect('/user/pay')

    cursor.execute("SELECT * FROM addresses WHERE user_id=?",
                   (session['user_id'],))
    addresses = cursor.fetchall()
    conn.close()

    cart_items = list(cart.values())

    # ✅ Calculate total here (CORRECT WAY)
    total = sum(item['price'] * item['quantity'] for item in cart_items)

    return render_template(
        "user/checkout.html",
        addresses=addresses,
        cart_items=cart_items,
        total=total
    )

#-------------------------------------------------------Buy Now Route ------------------------------------

@app.route('/user/buy-now/<int:product_id>', methods=['POST'])
def buy_now(product_id):

    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn = sqlite3.connect('smartcart.db')
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM products WHERE product_id = ?", (product_id,))
    product = cursor.fetchone()

    conn.close()

    if not product:
        flash("Product not found!", "danger")
        return redirect('/user/products')

    # Clear previous cart
    session['cart'] = {}

    # Add selected product
    session['cart'][str(product_id)] = {
        'name': product['name'],
        'price': float(product['price']),
        'quantity': 1
    }

    session.modified = True

    # 🔥 Go to checkout instead of pay
    return redirect('/user/checkout')




# =================================================================
# ROUTE:27 CREATE RAZORPAY ORDER
# =================================================================
@app.route('/user/pay', methods=['GET', 'POST'])
def user_pay():

    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    # 🔥 Handle address from checkout
    if request.method == "POST":
        selected_address_id = request.form.get("address_id")

        if not selected_address_id:
            flash("Please select an address.", "danger")
            return redirect('/user/checkout')

        # Store selected address
        session['selected_address_id'] = selected_address_id

    cart = session.get('cart', {})

    if not cart:
        flash("Your cart is empty!", "danger")
        return redirect('/user/products')

    total_amount = sum(item['price'] * item['quantity'] for item in cart.values())
    razorpay_amount = int(total_amount * 100)

    razorpay_order = razorpay_client.order.create({
        "amount": razorpay_amount,
        "currency": "INR",
        "payment_capture": "1"
    })

    session['razorpay_order_id'] = razorpay_order['id']

    return render_template(
    "user/payment.html",
    amount=total_amount,
    razorpay_amount=razorpay_amount,
    key_id=config.RAZORPAY_KEY_ID,
    order_id=razorpay_order['id']
)

# ------------------------------
# Route:29 Verify Payment and Store Order
# -----------------------------------------------
@app.route('/verify-payment', methods=['POST'])
def verify_payment():

    if 'user_id' not in session:
        flash("Please login.", "danger")
        return redirect('/user-login')

    razorpay_payment_id = request.form.get('razorpay_payment_id')
    razorpay_order_id = request.form.get('razorpay_order_id')
    razorpay_signature = request.form.get('razorpay_signature')

    if not (razorpay_payment_id and razorpay_order_id and razorpay_signature):
        flash("Payment verification failed.", "danger")
        return redirect('/user/cart')

    payload = {
        'razorpay_order_id': razorpay_order_id,
        'razorpay_payment_id': razorpay_payment_id,
        'razorpay_signature': razorpay_signature
    }

    try:
        razorpay_client.utility.verify_payment_signature(payload)
    except:
        flash("Payment verification failed.", "danger")
        return redirect('/user/cart')

    user_id = session['user_id']
    cart = session.get('cart', {})
    address_id = session.get('selected_address_id')

    if not cart:
        flash("Cart empty.", "danger")
        return redirect('/user/products')

    if not address_id:
        flash("Address not selected.", "danger")
        return redirect('/user/checkout')

    conn = get_db_connection()
    cursor = conn.cursor()

    try:
        # 🔒 Prevent duplicate payment
        cursor.execute("""
            SELECT order_id FROM orders
            WHERE razorpay_payment_id = ?
        """, (razorpay_payment_id,))
        existing_order = cursor.fetchone()

        if existing_order:
            conn.close()
            flash("Payment already processed.", "success")
            return redirect(f"/user/order-success/{existing_order['order_id']}")

        # 🔥 Validate stock before creating order
        for pid_str, item in cart.items():
            product_id = int(pid_str)
            quantity = item['quantity']

            cursor.execute("""
                SELECT stock, is_active
                FROM products
                WHERE product_id=?
            """, (product_id,))
            product = cursor.fetchone()

            if not product:
                raise Exception("Product not found")

            if product['is_active'] == 0:
                raise Exception("Product is disabled")

            if product['stock'] < quantity:
                raise Exception("Not enough stock")

        # 🧮 Calculate total
        total_amount = sum(item['price'] * item['quantity'] for item in cart.values())

        # ✅ Insert Order
        cursor.execute("""
            INSERT INTO orders 
            (user_id, address_id, razorpay_order_id, razorpay_payment_id,
             amount, payment_status, order_status)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            user_id,
            address_id,
            razorpay_order_id,
            razorpay_payment_id,
            total_amount,
            'paid',
            'Processing'
        ))

        order_id = cursor.lastrowid

        # 🔥 Insert Order Items + Update Stock
        for pid_str, item in cart.items():

            product_id = int(pid_str)
            quantity = item['quantity']
            price = item['price']
            product_name = item['name']
            total = quantity * price   # 🔥 IMPORTANT FIX

            # Insert order item (WITH total)
            cursor.execute("""
                INSERT INTO order_items
                (order_id, product_id, product_name, quantity, price, total)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                order_id,
                product_id,
                product_name,
                quantity,
                price,
                total
            ))

            # Reduce stock
            cursor.execute("""
                UPDATE products
                SET stock = stock - ?,
                    total_sold = total_sold + ?,
                    total_revenue = total_revenue + ?
                WHERE product_id = ?
            """, (
                quantity,
                quantity,
                total,
                product_id
            ))

            # Stock log
            cursor.execute("""
                INSERT INTO stock_logs
                (product_id, change_amount, action, performed_by_role)
                VALUES (?, ?, ?, ?)
            """, (
                product_id,
                -quantity,
                'Order Purchase',
                'system'
            ))

        conn.commit()

    except Exception as e:
        conn.rollback()
        flash(str(e), "danger")
        return redirect('/user/cart')

    finally:
        conn.close()

    # 🧹 Clear session
    session.pop('cart', None)
    session.pop('razorpay_order_id', None)
    session.pop('selected_address_id', None)

    flash("Payment successful!", "success")
    return redirect(f"/user/order-success/{order_id}")

#---------------------------------------------------------
# Route :30 Create a page to show order confirmation and order id:

#---------------------------------------------------
@app.route('/user/order-success/<int:order_db_id>')
def order_success(order_db_id):

    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    # 🔥 JOIN orders + addresses
    cursor.execute("""
        SELECT 
            o.order_id,
            o.razorpay_payment_id,
            o.amount,
            o.created_at,

            a.full_name,
            a.phone,
            a.house,
            a.area,
            a.city,
            a.state,
            a.pincode

        FROM orders o
        JOIN addresses a ON o.address_id = a.address_id
        WHERE o.order_id = ? AND o.user_id = ?
    """, (order_db_id, session['user_id']))

    order = cursor.fetchone()

    if not order:
        conn.close()
        flash("Order not found.", "danger")
        return redirect('/user/products')

    # Get order items
    cursor.execute("""
        SELECT product_name, quantity, price, total
        FROM order_items
        WHERE order_id = ?
    """, (order_db_id,))

    items = cursor.fetchall()

    conn.close()

    return render_template(
        "user/order_success.html",
        order=order,
        items=items
    )
#-------------------------------------------------------------------
# Route:31 Add a route to let users view past orders:

#----------------------------------------------------


@app.route('/user/my-orders')
def my_orders():
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM orders WHERE user_id=? ORDER BY created_at DESC", (session['user_id'],))
    orders = cursor.fetchall()

    cursor.close()
    conn.close()
    return render_template("user/my_orders.html", orders=orders)


# ----------------------------
# 32 GENERATE INVOICE PDF
# ----------------------------
@app.route("/user/download-invoice/<int:order_id>")
def download_invoice(order_id):

    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    # 🔥 JOIN orders + addresses
    cursor.execute("""
        SELECT 
            o.order_id,
            o.razorpay_payment_id,
            o.payment_status,
            o.amount,
            o.created_at,

            a.full_name,
            a.phone,
            a.house,
            a.area,
            a.city,
            a.state,
            a.pincode

        FROM orders o
        JOIN addresses a ON o.address_id = a.address_id
        WHERE o.order_id = ? AND o.user_id = ?
    """, (order_id, session['user_id']))

    order = cursor.fetchone()

    cursor.execute("""
        SELECT product_name, quantity, price
        FROM order_items
        WHERE order_id = ?
    """, (order_id,))
    items = cursor.fetchall()

    cursor.close()
    conn.close()

    if not order:
        flash("Order not found.", "danger")
        return redirect('/user/my-orders')

    # Render HTML template
    html = render_template("user/invoice.html", order=order, items=items)

    pdf = generate_pdf(html)
    if not pdf:
        flash("Error generating PDF", "danger")
        return redirect('/user/my-orders')

    response = make_response(pdf.getvalue())
    response.headers['Content-Type'] = 'application/pdf'
    response.headers['Content-Disposition'] = f"attachment; filename=invoice_{order_id}.pdf"

    return response


#-----------------------------Super Admin Signup -----------------------------------------
@app.route('/super-admin-signup', methods=['GET', 'POST'])
def super_admin_signup():

    # ----------------------------
    # Check if Super Admin exists
    # ----------------------------
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM super_admin")
    count = cursor.fetchone()[0]

    if count > 0:
        conn.close()
        flash("Super Admin already exists. Please login.", "danger")
        return redirect('/super-admin-login')

    # ----------------------------
    # GET Request
    # ----------------------------
    if request.method == 'GET':
        conn.close()
        return render_template("super_admin/super_admin_signup.html")

    # ----------------------------
    # POST Request
    # ----------------------------
    name = request.form.get('name', '').strip()
    email = request.form.get('email', '').strip()
    password = request.form.get('password', '')
    secret_code = request.form.get('secret_code', '').strip()

    # Basic validation
    if not name or not email or not password or not secret_code:
        conn.close()
        flash("All fields are required!", "danger")
        return redirect('/super-admin-signup')

    # Secret code validation
    if secret_code != config.SUPER_ADMIN_SECRET:
        conn.close()
        flash("Invalid secret code!", "danger")
        return redirect('/super-admin-signup')

    try:
        # Hash password securely
        hashed_password = bcrypt.hashpw(password.encode(), bcrypt.gensalt())

        cursor.execute("""
            INSERT INTO super_admin (name, email, password)
            VALUES (?, ?, ?)
        """, (name, email, hashed_password))

        conn.commit()
        flash("Super Admin created successfully!", "success")

    except Exception as e:
        conn.rollback()
        flash("Error creating Super Admin. Try again.", "danger")

    finally:
        conn.close()

    return redirect('/super-admin-login')

#----------------------------Super Admin Login ---------------------------------------------

@app.route('/super-admin-login', methods=['GET', 'POST'])
def super_admin_login():

    # ----------------------------
    # GET Request → Show Login Page
    # ----------------------------
    if request.method == 'GET':
        return render_template("super_admin/super_admin_login.html")
    
    # ----------------------------
    # POST Request → Process Login
    # ----------------------------
    email = request.form.get('email', '').strip()
    password = request.form.get('password', '')

    # Basic validation
    if not email or not password:
        flash("All fields are required!", "danger")
        return redirect('/super-admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    try:
        cursor.execute("SELECT * FROM super_admin WHERE email=?", (email,))
        admin = cursor.fetchone()

        if not admin:
            flash("Invalid email!", "danger")
            return redirect('/super-admin-login')

        if not bcrypt.checkpw(password.encode(), admin['password']):
            flash("Incorrect password!", "danger")
            return redirect('/super-admin-login')

        # ----------------------------
        # Successful Login
        # ----------------------------
        session['super_admin_id'] = admin['super_admin_id']
        session['super_admin_name'] = admin['name']

        flash("Login successful!", "success")
        return redirect('/super-admin-dashboard')

    except Exception:
        flash("Login failed. Please try again.", "danger")
        return redirect('/super-admin-login')

    finally:
        conn.close()

#----------------------------------------forgot password -------------------------------------------------


@app.route('/super-admin-forgot-password', methods=['GET','POST'])
def super_admin_forgot_password():

    if request.method == 'GET':
        return render_template("super_admin/super_admin_forgot_password.html")

    email = request.form['email']

    conn = sqlite3.connect("smartcart.db")
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM super_admin WHERE email=?", (email,))
    admin = cursor.fetchone()

    if not admin:
        flash("Email not found!", "danger")
        return redirect('/super-admin-forgot-password')

    token = str(uuid.uuid4())
    expiry = datetime.now() + timedelta(minutes=15)

    cursor.execute("""
        UPDATE super_admin
        SET reset_token=?, token_expiry=?
        WHERE email=?
    """, (token, expiry, email))

    conn.commit()
    conn.close()

    reset_link = f"http://127.0.0.1:5000/super-admin-reset-password/{token}"

    msg = Message(
        subject="Super Admin Password Reset",
        sender=config.MAIL_USERNAME,
        recipients=[email]
    )

    msg.body = f"""
Reset your SmartCart password:

{reset_link}

This link expires in 15 minutes.
"""

    mail.send(msg)

    flash("Reset link sent to your email!", "success")
    return redirect('/super-admin-login')


#------------------------------------------Reset Password ---------------------------------------------------


@app.route('/super-admin-reset-password/<token>', methods=['GET','POST'])
def super_admin_reset_password(token):

    conn = sqlite3.connect("smartcart.db")
    cursor = conn.cursor()

    cursor.execute("""
        SELECT * FROM super_admin
        WHERE reset_token=? AND token_expiry > ?
    """, (token, datetime.now()))

    admin = cursor.fetchone()

    if not admin:
        flash("Invalid or expired link!", "danger")
        return redirect('/super-admin-login')

    if request.method == 'POST':

        password = request.form['password']
        confirm_password = request.form['confirm_password']

        if password != confirm_password:
            flash("Passwords do not match!", "danger")
            return redirect(request.url)

        hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

        cursor.execute("""
            UPDATE super_admin
            SET password=?, reset_token=NULL, token_expiry=NULL
            WHERE super_admin_id=?
        """, (hashed_password, admin[0]))

        conn.commit()
        conn.close()

        flash("Password reset successful!", "success")
        return redirect('/super-admin-login')

    return render_template("super_admin/super_admin_reset_password.html")

#------------------------------ Super Admin Dashboard ---------------------------------
@app.route('/super-admin-dashboard')
def super_admin_dashboard():

    if 'super_admin_id' not in session:
        return redirect('/super-admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    # =========================
    # 🔹 Basic Stats
    # =========================
    cursor.execute("SELECT COUNT(*) FROM admin")
    total_admins = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM admin WHERE status='Pending'")
    pending_admins = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM users")
    total_users = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COALESCE(SUM(amount), 0)
        FROM orders
        WHERE payment_status='paid'
    """)
    total_revenue = cursor.fetchone()[0]

    # =========================
    # 🔥 Trending Products
    # =========================
    cursor.execute("""
        SELECT p.*, COALESCE(SUM(oi.quantity), 0) as total_sold
        FROM products p
        LEFT JOIN order_items oi ON p.product_id = oi.product_id
        GROUP BY p.product_id
        ORDER BY total_sold DESC
        LIMIT 5
    """)
    trending_products = cursor.fetchall()

    # =========================
    # ⚠️ Low Stock Alert
    # =========================
    cursor.execute("""
        SELECT COUNT(*)
        FROM products
        WHERE stock < 5 AND is_active=1
    """)
    low_stock_count = cursor.fetchone()[0]

    conn.close()

    return render_template(
        "super_admin/Super_admin_dashboard.html",
        total_admins=total_admins,
        pending_admins=pending_admins,
        total_users=total_users,
        total_revenue=total_revenue,
        trending_products=trending_products,
        low_stock_count=low_stock_count,
        super_admin_name=session['super_admin_name']
    )

#---------------------------------- Super Admin Profile------------------------
@app.route('/super-admin/profile', methods=['GET', 'POST'])
def super_admin_profile():

    if 'super_admin_id' not in session:
        flash("Please login first!", "danger")
        return render_template("super_admin/super_admin_profile.html")

    conn = get_db_connection()
    cursor = conn.cursor()

    super_admin_id = session['super_admin_id']

    cursor.execute("SELECT * FROM super_admin WHERE super_admin_id=?", (super_admin_id,))
    admin = cursor.fetchone()

    if request.method == 'POST':

        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip()
        new_password = request.form.get('password', '')
        new_image = request.files.get('profile_image')

        if not name or not email:
            flash("Name and Email are required!", "danger")
            return redirect('/super-admin/profile')

        # Password Handling
        if new_password:
            hashed_password = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt())
        else:
            hashed_password = admin['password']

        # Image Handling
        if new_image and new_image.filename != "":
            filename = secure_filename(new_image.filename)

            upload_folder = "static/uploads/super_admin_profiles"
            os.makedirs(upload_folder, exist_ok=True)

            image_path = os.path.join(upload_folder, filename)
            new_image.save(image_path)

            # Delete old image if exists
            if admin['profile_image']:
                old_path = os.path.join(upload_folder, admin['profile_image'])
                if os.path.exists(old_path):
                    os.remove(old_path)

            final_image = filename
        else:
            final_image = admin['profile_image']

        cursor.execute("""
            UPDATE super_admin
            SET name=?, email=?, password=?, profile_image=?
            WHERE super_admin_id=?
        """, (name, email, hashed_password, final_image, super_admin_id))

        conn.commit()

        session['super_admin_name'] = name

        flash("Profile updated successfully!", "success")
        return redirect('/super-admin/profile')

    conn.close()
    return render_template("super_admin/super_admin_profile.html", admin=admin)





#----------------------------Manage Admins -------------------------------------------

@app.route('/super-admin/manage-admins')
def manage_admins():

    if 'super_admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/super-admin-login')

    search = request.args.get('search', '').strip()
    status_filter = request.args.get('status', '').strip()

    conn = get_db_connection()
    cursor = conn.cursor()

    query = "SELECT * FROM admin WHERE 1=1"
    params = []

    # Search by name or email
    if search:
        query += " AND (name LIKE ? OR email LIKE ?)"
        params.append(f"%{search}%")
        params.append(f"%{search}%")

    # Filter by status
    if status_filter:
        query += " AND status = ?"
        params.append(status_filter)

    query += " ORDER BY created_at DESC"

    cursor.execute(query, params)
    admins = cursor.fetchall()

    conn.close()

    return render_template(
        "super_admin/manage_admins.html",
        admins=admins
    )
#---------------------------------Approve / Bloack -------------------------------------------
@app.route('/super-admin/update-status/<int:admin_id>', methods=['POST'])
def update_admin_status(admin_id):

    if 'super_admin_id' not in session:
        return redirect('/super-admin-login')

    new_status = request.form.get('status')

    allowed_status = ['Approved', 'Blocked', 'Pending']

    if new_status not in allowed_status:
        flash("Invalid status!", "danger")
        return redirect('/super-admin/manage-admins')

    conn = get_db_connection()
    cursor = conn.cursor()

    # Check admin exists
    cursor.execute("SELECT admin_id FROM admin WHERE admin_id=?", (admin_id,))
    admin = cursor.fetchone()

    if not admin:
        conn.close()
        flash("Admin not found!", "danger")
        return redirect('/super-admin/manage-admins')

    # Update status
    cursor.execute(
        "UPDATE admin SET status=? WHERE admin_id=?",
        (new_status, admin_id)
    )

    conn.commit()
    conn.close()

    flash("Admin status updated successfully!", "success")
    return redirect('/super-admin/manage-admins')



#--------------------------------------Admins Details---------------------------------------
@app.route('/super-admin/admin/<int:admin_id>')
def view_admin(admin_id):

    # 🔐 Check Super Admin Login
    if 'super_admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/super-admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    # =========================
    # 🔹 Fetch Admin Info
    # =========================
    cursor.execute("""
        SELECT *
        FROM admin
        WHERE admin_id = ?
    """, (admin_id,))
    
    admin = cursor.fetchone()

    if not admin:
        conn.close()
        flash("Admin not found!", "danger")
        return redirect('/super-admin/manage-admins')

    # =========================
    # 🔹 Total Products of this Admin
    # =========================
    cursor.execute("""
        SELECT COUNT(*)
        FROM products
        WHERE owner_id = ?
        AND owner_role = 'admin'
    """, (admin_id,))
    
    total_products = cursor.fetchone()[0]

    # =========================
    # 🔹 Total Revenue of this Admin
    # =========================
    cursor.execute("""
        SELECT COALESCE(SUM(oi.quantity * oi.price), 0)
        FROM order_items oi
        JOIN products p ON oi.product_id = p.product_id
        JOIN orders o ON oi.order_id = o.order_id
        WHERE p.owner_id = ?
        AND p.owner_role = 'admin'
        AND o.payment_status = 'paid'
    """, (admin_id,))
    
    total_revenue = cursor.fetchone()[0]

    # =========================
    # 🔹 Total Orders
    # =========================
    cursor.execute("""
        SELECT COUNT(DISTINCT oi.order_id)
        FROM order_items oi
        JOIN products p ON oi.product_id = p.product_id
        WHERE p.owner_id = ?
        AND p.owner_role = 'admin'
    """, (admin_id,))
    
    total_orders = cursor.fetchone()[0]

    # =========================
    # 🔹 Low Stock Products
    # =========================
    cursor.execute("""
        SELECT COUNT(*)
        FROM products
        WHERE owner_id = ?
        AND owner_role = 'admin'
        AND stock < 5
    """, (admin_id,))
    
    low_stock_count = cursor.fetchone()[0]

    conn.close()

    return render_template(
        "super_admin/admin_details.html",
        admin=admin,
        total_products=total_products,
        total_revenue=total_revenue,
        total_orders=total_orders,
        low_stock_count=low_stock_count
    )

#---------------------------------Super Admin Add Products ------------------------------------

@app.route('/super-admin/add-product', methods=['GET', 'POST'])
def super_admin_add_product():

    if 'super_admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/super-admin-login')

    if request.method == 'GET':
        return render_template("super_admin/add_product.html")

    # 🔹 Get form data
    name = request.form['name']
    description = request.form['description']
    category = request.form['category']
    price = request.form['price']
    stock = request.form['stock']
    image_file = request.files['image']

    if image_file.filename == "":
        flash("Please upload product image!", "danger")
        return redirect('/super-admin/add-product')

    filename = secure_filename(image_file.filename)
    image_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    image_file.save(image_path)

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO products
        (owner_id, owner_role, name, description, category, price, stock, image)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        session['super_admin_id'],
        'super_admin',
        name,
        description,
        category,
        price,
        stock,
        filename
    ))

    conn.commit()
    conn.close()

    flash("Product added successfully!", "success")
    return redirect('/super-admin/add-product')

# -------------------------------------------super Admin All Products manage-------------------------------------


@app.route('/super-admin/manage-products')
def super_admin_manage_products():

    if 'super_admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/super-admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    # 🔥 Get all products with owner info
    cursor.execute("""
        SELECT p.*,
               CASE 
                   WHEN p.owner_role = 'admin' THEN a.name
                   WHEN p.owner_role = 'super_admin' THEN 'Super Admin'
               END AS owner_name
        FROM products p
        LEFT JOIN admin a 
            ON p.owner_id = a.admin_id 
            AND p.owner_role = 'admin'
        ORDER BY p.created_at DESC
    """)

    products = cursor.fetchall()
    conn.close()

    return render_template(
        "super_admin/manage_products.html",
        products=products
    )

# ---------------------Super Admin Toggle product  Active / Diasable ----------------------------------------------------



@app.route('/super-admin/toggle-product/<int:product_id>')
def toggle_product(product_id):

    if 'super_admin_id' not in session:
        return redirect('/super-admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE products
        SET is_active = CASE WHEN is_active = 1 THEN 0 ELSE 1 END
        WHERE product_id = ?
    """, (product_id,))

    conn.commit()
    conn.close()

    flash("Product status updated!", "success")
    return redirect('/super-admin/manage-products')


#------------------------------------Super Admin Edit  Products  ---------------------------------------------

@app.route('/super-admin/edit-product/<int:product_id>', methods=['GET', 'POST'])
def super_admin_edit_product(product_id):

    if 'super_admin_id' not in session:
        return redirect('/super-admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM products WHERE product_id=?", (product_id,))
    product = cursor.fetchone()

    if not product:
        conn.close()
        flash("Product not found!", "danger")
        return redirect('/super-admin/manage-products')

    if request.method == 'POST':

        name = request.form.get('name', '').strip()
        description = request.form.get('description', '').strip()
        category = request.form.get('category', '').strip()

        # 🔒 Validate price & stock
        try:
            price = float(request.form.get('price', 0))
            new_stock = int(request.form.get('stock', 0))

            if price < 0 or new_stock < 0:
                raise ValueError

        except:
            conn.close()
            flash("Invalid price or stock value!", "danger")
            return redirect(request.url)

        # 🔥 STOCK LOGIC
        old_stock = product['stock']
        difference = new_stock - old_stock

        if difference != 0:
            cursor.execute("""
                INSERT INTO stock_logs 
                (product_id, change_amount, action, performed_by_role, performed_by_id)
                VALUES (?, ?, ?, ?, ?)
            """, (
                product_id,
                difference,
                'Manual Update',
                'super_admin',
                session['super_admin_id']
            ))

        # 🔒 Image handling
        image_file = request.files.get('image')
        final_image = product['image']

        if image_file and image_file.filename != "":
            filename = secure_filename(image_file.filename)
            unique_name = f"{uuid.uuid4().hex}_{filename}"
            image_path = os.path.join(app.config['UPLOAD_FOLDER'], unique_name)
            image_file.save(image_path)

            # 🔥 Delete old image
            old_image_path = os.path.join(app.config['UPLOAD_FOLDER'], product['image'])
            if os.path.exists(old_image_path):
                os.remove(old_image_path)

            final_image = unique_name

        # Optional: auto disable if stock = 0
        is_active = 0 if new_stock == 0 else 1

        cursor.execute("""
            UPDATE products
            SET name=?, description=?, category=?, price=?, stock=?, image=?, is_active=?
            WHERE product_id=?
        """, (
            name, description, category,
            price, new_stock, final_image, is_active,
            product_id
        ))

        conn.commit()
        conn.close()

        flash("Product updated successfully!", "success")
        return redirect('/super-admin/manage-products')

    conn.close()
    return render_template("super_admin/edit_product.html", product=product)











# ------------------------- RUN APP ------------------------
if __name__ == '__main__':
    app.run(debug=True)

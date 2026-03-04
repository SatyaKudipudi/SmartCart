
-- =====================================
-- SUPER ADMIN
-- =====================================
DROP TABLE IF EXISTS super_admin;

CREATE TABLE super_admin (
    super_admin_id INTEGER PRIMARY KEY AUTOINCREMENT,

    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password BLOB NOT NULL,

    profile_image TEXT,

    is_active INTEGER DEFAULT 1 CHECK(is_active IN (0,1)),

    reset_token TEXT,
    token_expiry DATETIME,

    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- =====================================
-- ADMIN (VENDORS)
-- =====================================
CREATE TABLE admin (
    admin_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password BLOB NOT NULL,
    profile_image TEXT,
    status TEXT DEFAULT 'Pending' 
        CHECK(status IN ('Pending','Approved','Rejected','Suspended')),
    is_active INTEGER DEFAULT 1,
    reset_token TEXT,
    token_expiry DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- =====================================
-- USERS
-- =====================================
CREATE TABLE users (
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password BLOB NOT NULL,
    profile_image TEXT,
    is_active INTEGER DEFAULT 1,
    reset_token TEXT,
    token_expiry DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- =====================================
-- USER ADDRESSES
-- =====================================
CREATE TABLE addresses (
    address_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,

    full_name TEXT NOT NULL,
    phone TEXT NOT NULL,
    house TEXT NOT NULL,
    area TEXT NOT NULL,
    city TEXT NOT NULL,
    state TEXT NOT NULL,
    pincode TEXT NOT NULL,

    is_default INTEGER DEFAULT 0 CHECK(is_default IN (0,1)),
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

-- =====================================
-- PRODUCTS
-- =====================================
CREATE TABLE products (
    product_id INTEGER PRIMARY KEY AUTOINCREMENT,

    owner_id INTEGER NOT NULL,
    owner_role TEXT NOT NULL 
        CHECK(owner_role IN ('admin','super_admin')),

    name TEXT NOT NULL,
    description TEXT,
    category TEXT,
    price REAL NOT NULL CHECK(price >= 0),
    stock INTEGER DEFAULT 0 CHECK(stock >= 0),
    image TEXT,

    views INTEGER DEFAULT 0,
    total_sold INTEGER DEFAULT 0,
    total_revenue REAL DEFAULT 0,

    is_active INTEGER DEFAULT 1 CHECK(is_active IN (0,1)),

    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- =====================================
-- ORDERS
-- =====================================
CREATE TABLE orders (
    order_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    address_id INTEGER NOT NULL,

    razorpay_order_id TEXT,
    razorpay_payment_id TEXT UNIQUE, -- prevent duplicate payment

    amount REAL NOT NULL CHECK(amount >= 0),
    payment_status TEXT DEFAULT 'pending'
        CHECK(payment_status IN ('pending','paid','failed')),
    order_status TEXT DEFAULT 'Processing'
        CHECK(order_status IN 
        ('Processing','Shipped','Delivered','Cancelled')),

    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE,
    FOREIGN KEY (address_id) REFERENCES addresses(address_id)
);

-- =====================================
-- ORDER ITEMS
-- =====================================
CREATE TABLE order_items (
    order_item_id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,

    product_name TEXT NOT NULL, -- snapshot
    quantity INTEGER NOT NULL CHECK(quantity > 0),
    price REAL NOT NULL CHECK(price >= 0),
    total REAL NOT NULL,

    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (order_id) REFERENCES orders(order_id) ON DELETE CASCADE,
    FOREIGN KEY (product_id) REFERENCES products(product_id)
);

-- =====================================
-- STOCK LOGS
-- =====================================
CREATE TABLE stock_logs (
    stock_log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL,
    change_amount INTEGER NOT NULL,
    action TEXT NOT NULL,
    performed_by_role TEXT,
    performed_by_id INTEGER,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (product_id) REFERENCES products(product_id) ON DELETE CASCADE
);

-- =====================================
-- ACTIVITY LOGS
-- =====================================
CREATE TABLE activity_logs (
    activity_id INTEGER PRIMARY KEY AUTOINCREMENT,
    role TEXT,
    user_id INTEGER,
    action TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- =====================================
-- PERFORMANCE INDEXES
-- =====================================
CREATE INDEX idx_products_owner 
ON products(owner_id, owner_role);

CREATE INDEX idx_products_active 
ON products(is_active);

CREATE INDEX idx_orders_user 
ON orders(user_id);

CREATE INDEX idx_orders_payment 
ON orders(razorpay_payment_id);

CREATE INDEX idx_order_items_order 
ON order_items(order_id);

CREATE INDEX idx_order_items_product 
ON order_items(product_id);

CREATE INDEX idx_addresses_user 
ON addresses(user_id);


CREATE TABLE wishlist (
    wishlist_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, product_id),
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE,
    FOREIGN KEY (product_id) REFERENCES products(product_id) ON DELETE CASCADE
);

CREATE TABLE product_ratings (
    rating_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    rating INTEGER CHECK(rating BETWEEN 1 AND 5),
    review TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, product_id),
    FOREIGN KEY (user_id) REFERENCES users(user_id),
    FOREIGN KEY (product_id) REFERENCES products(product_id)
);
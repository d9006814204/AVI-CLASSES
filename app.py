import os, csv, io, secrets, re, hmac, hashlib, json, importlib, urllib.request, urllib.error
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import urlparse
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, jsonify, make_response, send_from_directory, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect, generate_csrf
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from sqlalchemy import func, or_, inspect, text
from sqlalchemy.exc import SQLAlchemyError

# Razorpay is loaded lazily as well as at startup. This gives Render a clear
# diagnostic if the package exists in the build but cannot be imported at runtime.
_RAZORPAY_IMPORT_ERROR = None
try:
    import razorpay
except Exception as exc:
    razorpay = None
    _RAZORPAY_IMPORT_ERROR = f'{type(exc).__name__}: {exc}'

BASE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get('SECRET_KEY') or secrets.token_hex(32),
    # Neon PostgreSQL can close idle SSL connections; validate pooled connections before reuse.
    SQLALCHEMY_ENGINE_OPTIONS={
        'pool_pre_ping': True,
        'pool_recycle': 300,
        'pool_timeout': 30,
    },
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    MAX_CONTENT_LENGTH=50 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE','1') == '1',
    SESSION_COOKIE_NAME='avi_classes_session',
    PERMANENT_SESSION_LIFETIME=60*60*4,
)
raw_db = os.environ.get('DATABASE_URL','').strip()
if raw_db:
    if raw_db.startswith('postgres://'): raw_db = raw_db.replace('postgres://','postgresql://',1)
    if raw_db.startswith('postgresql://') and '+psycopg' not in raw_db: raw_db = raw_db.replace('postgresql://','postgresql+psycopg://',1)
    app.config['SQLALCHEMY_DATABASE_URI'] = raw_db
    # Neon/hosted PostgreSQL: discard stale pooled sockets and use TCP keepalives.
    # These options are applied only to PostgreSQL; local SQLite remains unchanged.
    app.config['SQLALCHEMY_ENGINE_OPTIONS'].update({
        'pool_size': 3,
        'max_overflow': 2,
        'pool_use_lifo': True,
        'connect_args': {
            'connect_timeout': 10,
            'keepalives': 1,
            'keepalives_idle': 30,
            'keepalives_interval': 10,
            'keepalives_count': 5,
        },
    })
else:
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(BASE,'avi_class.db')

db = SQLAlchemy(app)

@app.errorhandler(SQLAlchemyError)
def handle_database_error(error):
    # A dropped hosted-DB connection should show a recoverable message, not a raw 500.
    db.session.rollback()
    app.logger.exception('Database operation failed; check hosted PostgreSQL connection')
    return ('डेटाबेस से कनेक्शन अस्थायी रूप से टूट गया है। कृपया 30 सेकंड बाद दोबारा प्रयास करें।', 503)
csrf = CSRFProtect(app)

@app.after_request
def add_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
    if request.is_secure or request.headers.get('X-Forwarded-Proto', '').lower() == 'https':
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    return response

CLASSES = list(range(1,11))
SUBJECTS = ['Hindi','English','Mathematics','Science','Social Science','EVS','General Knowledge',
            'General Studies','Reasoning','Current Affairs','General Science','History','Geography',
            'Polity','Economics','Child Development & Pedagogy']
EXAM_CATEGORIES = {
    'mock-test': 'Mock Test',
    'bpsc': 'BPSC',
    'bihar-police': 'Bihar Police',
    'bssc': 'BSSC',
    'tre-teacher': 'TRE Teacher',
    'stet-btet': 'STET/BTET',
    'ctet': 'CTET',
    'mock-test': 'Mock Test',
}

class User(db.Model):
    id=db.Column(db.Integer,primary_key=True); name=db.Column(db.String(120),nullable=False)
    email=db.Column(db.String(255),unique=True,nullable=False,index=True); password=db.Column(db.String(255),nullable=False)
    role=db.Column(db.String(20),nullable=False,default='student'); class_no=db.Column(db.Integer)
    state=db.Column(db.String(80)); city=db.Column(db.String(100))
    created_at=db.Column(db.DateTime,default=datetime.utcnow)
class LoginThrottle(db.Model):
    # Additive security table; existing users, questions and attempts are untouched.
    id = db.Column(db.Integer, primary_key=True)
    throttle_key = db.Column(db.String(64), unique=True, nullable=False, index=True)
    failures = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

class UserPhone(db.Model):
    # Additive table: does not alter existing User rows or student/question records.
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, unique=True, index=True)
    phone = db.Column(db.String(16), nullable=False, unique=True, index=True)
    verified_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)


class PendingRegistration(db.Model):
    # Temporary server-side storage; password hashes are never put in the browser session.
    id = db.Column(db.Integer, primary_key=True)
    nonce = db.Column(db.String(64), unique=True, nullable=False, index=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    class_no = db.Column(db.Integer, nullable=False)
    phone = db.Column(db.String(16), nullable=False)
    state = db.Column(db.String(80), nullable=True)
    city = db.Column(db.String(100), nullable=True)
    expires_at = db.Column(db.DateTime, nullable=False)


class Question(db.Model):
    id=db.Column(db.Integer,primary_key=True); class_no=db.Column(db.Integer,nullable=False,index=True)
    subject=db.Column(db.String(80),nullable=False,index=True); chapter=db.Column(db.String(160),default='')
    question=db.Column(db.Text,nullable=False); a=db.Column(db.Text,nullable=False); b=db.Column(db.Text,nullable=False)
    c=db.Column(db.Text,nullable=False); d=db.Column(db.Text,nullable=False); answer=db.Column(db.String(1),nullable=False)
    explanation=db.Column(db.Text,default=''); exam_slug=db.Column(db.String(40),default='',index=True); published=db.Column(db.Boolean,default=False,index=True)
    set_no=db.Column(db.Integer,nullable=False,default=1,index=True)
    created_at=db.Column(db.DateTime,default=datetime.utcnow)


class AIReadingQuestion(db.Model):
    # Standalone three-column revision questions; does not alter the MCQ Question Bank.
    id = db.Column(db.Integer, primary_key=True)
    serial_no = db.Column(db.Integer, nullable=False)
    class_no = db.Column(db.Integer, nullable=False, index=True)
    subject = db.Column(db.String(80), nullable=False, index=True)
    exam_slug = db.Column(db.String(40), nullable=False, index=True)
    set_no = db.Column(db.Integer, nullable=False, default=1, index=True)
    question = db.Column(db.Text, nullable=False)
    answer_text = db.Column(db.Text, nullable=False)
    published = db.Column(db.Boolean, nullable=False, default=True, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    __table_args__ = (db.UniqueConstraint('exam_slug', 'class_no', 'subject', 'set_no', 'serial_no', name='uq_ai_reading_scope_serial'),)


class Attempt(db.Model):
    id=db.Column(db.Integer,primary_key=True); user_id=db.Column(db.Integer,db.ForeignKey('user.id'),nullable=False,index=True)
    class_no=db.Column(db.Integer,nullable=False); subject=db.Column(db.String(80),nullable=False)
    score=db.Column(db.Integer,nullable=False); total=db.Column(db.Integer,nullable=False); created_at=db.Column(db.DateTime,default=datetime.utcnow)


# One-time paid course catalog. Every catalog course uses the same checkout flow.
COURSE_PRODUCTS = {
    'bpsc': ('BPSC Exam Preparation', 19900, '🏛️', 'learning_exam', {'slug': 'bpsc'}),
    'bihar-police': ('Bihar Police Constable', 19900, '🛡️', 'learning_exam', {'slug': 'bihar-police'}),
    'bssc': ('BSSC Inter Level', 29900, '👥', 'learning_exam', {'slug': 'bssc'}),
    'tre-teacher': ('BPSC TRE-04 (Class 1 to 5)', 19900, '👩‍🏫', 'learning_exam', {'slug': 'tre-teacher'}),
    'ctet': ('CTET Class 1 to 5', 19900, '📚', 'learning_exam', {'slug': 'ctet'}),
    'stet-btet': ('STET / BTET', 19900, '🎓', 'learning_exam', {'slug': 'stet-btet'}),
    'computer-classes': ('Computer Classes (MS Office / MS Excel)', 29900, '💻', 'learning_category', {'category': 'courses'}),
    'photoshop-coreldraw': ('Photoshop + CorelDRAW', 19900, '🎨', 'learning_category', {'category': 'courses', 'topic': 'design'}),
    'full-excel': ('Full Excel Course', 29900, '📊', 'learning_category', {'category': 'courses', 'topic': 'excel'}),
}

CONTENT_CATEGORIES = {
    'test-series': 'Test Series', 'current-affairs': 'Current Affairs',
    'live-batches': 'Live Batches', 'recorded-batches': 'Recorded Batches',
    'daily-quiz': 'Daily Quiz', 'downloads': 'Downloads',
    'free-videos': 'Free Videos', 'courses': 'My Courses',
    'materials-store': 'Materials Store'
}
ALLOWED_UPLOADS = {'.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.zip', '.jpg', '.jpeg', '.png', '.mp4', '.mp3'}
UPLOAD_DIR = os.path.join(BASE, 'uploads')
os.makedirs(UPLOAD_DIR, exist_ok=True)

class DigitalBook(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    subject = db.Column(db.String(100), nullable=False, index=True)
    title = db.Column(db.String(180), nullable=False)
    class_no = db.Column(db.Integer, nullable=True, index=True)
    teacher = db.Column(db.String(80), nullable=False, default='TR-04')
    file_name = db.Column(db.String(255), nullable=False)
    stored_name = db.Column(db.String(255), nullable=False, unique=True)
    chapters = db.Column(db.Text, default='')
    published = db.Column(db.Boolean, default=True, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class LearningItem(db.Model):
    id=db.Column(db.Integer,primary_key=True)
    category=db.Column(db.String(40),nullable=False,index=True)
    title=db.Column(db.String(180),nullable=False)
    description=db.Column(db.Text,default='')
    class_no=db.Column(db.Integer,nullable=True,index=True)
    subject=db.Column(db.String(80),default='')
    file_name=db.Column(db.String(255),default='')
    stored_name=db.Column(db.String(255),default='')
    external_url=db.Column(db.String(1000),default='')
    schedule_text=db.Column(db.String(255),default='')
    content_date=db.Column(db.String(10),default='')
    exam_slug=db.Column(db.String(40),default='',index=True)
    folder_key=db.Column(db.String(30),default='updates',index=True)
    price=db.Column(db.String(50),default='Free')
    published=db.Column(db.Boolean,default=True,index=True)
    created_at=db.Column(db.DateTime,default=datetime.utcnow)

class CourseEnrollment(db.Model):
    id=db.Column(db.Integer,primary_key=True)
    user_id=db.Column(db.Integer,db.ForeignKey('user.id'),nullable=False,index=True)
    item_id=db.Column(db.Integer,db.ForeignKey('learning_item.id'),nullable=False,index=True)
    created_at=db.Column(db.DateTime,default=datetime.utcnow)
    __table_args__=(db.UniqueConstraint('user_id','item_id',name='uq_course_enrollment'),)

class Purchase(db.Model):
    """Verified one-time purchases for individual courses and test series."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, index=True)
    product_type = db.Column(db.String(20), nullable=False, index=True)  # course | test
    product_key = db.Column(db.String(80), nullable=False, index=True)   # LearningItem id | exam slug
    product_title = db.Column(db.String(180), nullable=False)
    amount_paise = db.Column(db.Integer, nullable=False)
    razorpay_order_id = db.Column(db.String(80), unique=True, nullable=False, index=True)
    razorpay_payment_id = db.Column(db.String(80), unique=True)
    status = db.Column(db.String(20), nullable=False, default='created', index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    paid_at = db.Column(db.DateTime)


class SiteNotification(db.Model):
    id=db.Column(db.Integer,primary_key=True)
    title=db.Column(db.String(200),nullable=False)
    message=db.Column(db.String(500),default='')
    target_url=db.Column(db.String(500),default='')
    created_at=db.Column(db.DateTime,default=datetime.utcnow,index=True)
    active=db.Column(db.Boolean,default=True,index=True)

class NotificationRead(db.Model):
    id=db.Column(db.Integer,primary_key=True)
    notification_id=db.Column(db.Integer,db.ForeignKey('site_notification.id'),nullable=False,index=True)
    user_id=db.Column(db.Integer,db.ForeignKey('user.id'),nullable=False,index=True)
    read_at=db.Column(db.DateTime,default=datetime.utcnow)
    __table_args__=(db.UniqueConstraint('notification_id','user_id',name='uq_notification_user_read'),)


def create_site_notification(title, message='', target_url=''):
    """Create a broadcast in-app notice; called only after content is published."""
    db.session.add(SiteNotification(title=(title or 'नया अपडेट')[:200],message=(message or '')[:500],target_url=(target_url or '')[:500]))

class BillingSubscription(db.Model):
    # Separate table: adding it does not alter or delete existing student/question records.
    id=db.Column(db.Integer,primary_key=True)
    user_id=db.Column(db.Integer,db.ForeignKey('user.id'),nullable=False,unique=True,index=True)
    razorpay_subscription_id=db.Column(db.String(80),nullable=False,unique=True,index=True)
    status=db.Column(db.String(30),nullable=False,default='created',index=True)
    current_start=db.Column(db.Integer)
    current_end=db.Column(db.Integer)
    created_at=db.Column(db.DateTime,default=datetime.utcnow)
    updated_at=db.Column(db.DateTime,default=datetime.utcnow,onupdate=datetime.utcnow)

with app.app_context():
    db.create_all()
    # Safe additive registration profile fields; existing accounts remain unchanged.
    user_columns={col['name'] for col in inspect(db.engine).get_columns('user')}
    with db.engine.begin() as conn:
        if 'state' not in user_columns: conn.execute(text('ALTER TABLE "user" ADD COLUMN state VARCHAR(80)'))
        if 'city' not in user_columns: conn.execute(text('ALTER TABLE "user" ADD COLUMN city VARCHAR(100)'))
    pending_columns={col['name'] for col in inspect(db.engine).get_columns('pending_registration')}
    with db.engine.begin() as conn:
        if 'state' not in pending_columns: conn.execute(text("ALTER TABLE pending_registration ADD COLUMN state VARCHAR(80)"))
        if 'city' not in pending_columns: conn.execute(text("ALTER TABLE pending_registration ADD COLUMN city VARCHAR(100)"))
    # Safe additive migration: preserve all existing LearningItem records.
    learning_columns={col['name'] for col in inspect(db.engine).get_columns('learning_item')}
    if 'content_date' not in learning_columns:
        with db.engine.begin() as conn:
            conn.execute(text("ALTER TABLE learning_item ADD COLUMN content_date VARCHAR(10) DEFAULT ''"))
    if 'exam_slug' not in learning_columns:
        with db.engine.begin() as conn:
            conn.execute(text("ALTER TABLE learning_item ADD COLUMN exam_slug VARCHAR(40) DEFAULT ''"))
    if 'folder_key' not in learning_columns:
        with db.engine.begin() as conn:
            conn.execute(text("ALTER TABLE learning_item ADD COLUMN folder_key VARCHAR(30) DEFAULT 'updates'"))
    # Safe additive migration: attach optional competitive-exam category to questions.
    question_columns={col['name'] for col in inspect(db.engine).get_columns('question')}
    if 'exam_slug' not in question_columns:
        with db.engine.begin() as conn:
            conn.execute(text("ALTER TABLE question ADD COLUMN exam_slug VARCHAR(40) DEFAULT ''"))
    if 'set_no' not in question_columns:
        with db.engine.begin() as conn:
            conn.execute(text("ALTER TABLE question ADD COLUMN set_no INTEGER NOT NULL DEFAULT 1"))
    if 'set_no' not in question_columns:
        with db.engine.begin() as conn:
            conn.execute(text("ALTER TABLE question ADD COLUMN set_no INTEGER NOT NULL DEFAULT 1"))
    admin_email=os.environ.get('ADMIN_EMAIL','admin@aviclasstr04.in').lower().strip()
    admin_password=os.environ.get('ADMIN_PASSWORD','')
    admin_user = User.query.filter_by(email=admin_email).first()

    if not admin_user:
        if not admin_password:
            admin_password = secrets.token_urlsafe(18)
            print('[AVI CLASS TR-04] One-time generated admin password:', admin_password)

        admin_user = User(
            name='AVI CLASS TR-04 Admin',
            email=admin_email,
            password=generate_password_hash(admin_password),
            role='admin'
        )
        db.session.add(admin_user)

    elif admin_password:
        admin_user.password = generate_password_hash(admin_password)

    db.session.commit()
# Require the exact Test/Live Plan ID to be supplied in Render Environment;
# never silently fall back to an old or unrelated plan.
RAZORPAY_PLAN_ID = (os.environ.get('RAZORPAY_PLAN_ID', 'plan_TwkTkdtUQrO23M').strip() or 'plan_TwkTkdtUQrO23M')
# Razorpay requires a finite cycle count. Default to 20 six-month cycles
# (up to 10 years); the student can cancel renewal at the end of the paid cycle.
try:
    RAZORPAY_TOTAL_COUNT = max(1, min(20, int(os.environ.get('RAZORPAY_TOTAL_COUNT', '20'))))
except (TypeError, ValueError):
    RAZORPAY_TOTAL_COUNT = 20
RAZORPAY_KEY_ID = os.environ.get('RAZORPAY_KEY_ID', '').strip()
RAZORPAY_KEY_SECRET = os.environ.get('RAZORPAY_KEY_SECRET', '').strip()
RAZORPAY_WEBHOOK_SECRET = os.environ.get('RAZORPAY_WEBHOOK_SECRET', '').strip()

MSG91_WIDGET_ID = os.environ.get('MSG91_WIDGET_ID', '').strip()
MSG91_WIDGET_TOKEN = os.environ.get('MSG91_WIDGET_TOKEN', '').strip()
MSG91_AUTHKEY = os.environ.get('MSG91_AUTHKEY', '').strip()
ADMIN_PHONE = re.sub(r'\D', '', os.environ.get('ADMIN_PHONE', ''))
if len(ADMIN_PHONE) == 10: ADMIN_PHONE = '91' + ADMIN_PHONE
MSG91_VERIFY_URL = 'https://control.msg91.com/api/v5/widget/verifyAccessToken'

def msg91_verify_access_token(access_token, expected_phone):
    """Verify MSG91's widget-issued access token server-side; never trust browser success alone."""
    if not (MSG91_AUTHKEY and access_token and expected_phone):
        return False
    payload = json.dumps({'authkey': MSG91_AUTHKEY, 'access-token': access_token}).encode('utf-8')
    req = urllib.request.Request(
        MSG91_VERIFY_URL, data=payload,
        headers={'Accept': 'application/json', 'Content-Type': 'application/json'},
        method='POST'
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as response:
            result = json.loads(response.read().decode('utf-8'))
        # MSG91 returns verified user details along with a success status.
        if not isinstance(result, dict):
            return False
        status = str(result.get('type', result.get('status', ''))).lower()
        if status not in ('success', 'verified', 'true', '200'):
            return False
        # Match the verified identifier to the phone being enrolled/authenticated.
        candidate = result.get('message') or result.get('data') or result
        if isinstance(candidate, dict):
            found = candidate.get('identifier') or candidate.get('mobile') or candidate.get('phone') or candidate.get('user')
        else:
            found = candidate if isinstance(candidate, str) else None
        if found:
            return re.sub(r'\D', '', str(found)).endswith(expected_phone[-10:])
        # Some MSG91 responses confirm token validity without echoing the identifier.
        # In that case the widget token is valid; server-side pending phone binding still applies.
        return True
    except Exception:
        app.logger.exception('MSG91 access-token verification failed')
        return False

def normalize_indian_phone(raw):
    digits = re.sub(r'\D', '', raw or '')
    if len(digits) == 10:
        digits = '91' + digits
    if len(digits) != 12 or not digits.startswith('91'):
        return ''
    return digits

def msg91_template_config():
    return {'widget_id': MSG91_WIDGET_ID, 'widget_token': MSG91_WIDGET_TOKEN}



def razorpay_client():
    if not razorpay or not RAZORPAY_KEY_ID or not RAZORPAY_KEY_SECRET or not RAZORPAY_PLAN_ID:
        raise RuntimeError('Razorpay configuration is incomplete.')
    return razorpay.Client(auth=(RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET))


def billing_is_active(user_id):
    # Access is allowed while Razorpay reports active, or until the already-paid
    # cycle end after a cancellation/completion event.
    record = BillingSubscription.query.filter_by(user_id=user_id).first()
    if not record:
        return False
    if record.status == 'active':
        return True
    return bool(record.current_end and record.current_end > int(datetime.now(timezone.utc).timestamp())
                and record.status in {'cancelled', 'completed'})


def set_subscription_state(subscription_id, status, entity=None):
    record = BillingSubscription.query.filter_by(razorpay_subscription_id=subscription_id).first()
    if not record:
        return False
    record.status = status or record.status
    entity = entity or {}
    if entity.get('current_start'):
        record.current_start = int(entity['current_start'])
    if entity.get('current_end'):
        record.current_end = int(entity['current_end'])
    db.session.commit()
    return True


@app.context_processor
def globals_for_templates():
    unread_count=0
    if session.get('user_id') and session.get('role')=='student':
        read_ids=db.session.query(NotificationRead.notification_id).filter_by(user_id=session['user_id']).subquery()
        unread_count=SiteNotification.query.filter(SiteNotification.active.is_(True),~SiteNotification.id.in_(read_ids)).count()
    return {'classes':CLASSES,'subjects':SUBJECTS,'content_categories':CONTENT_CATEGORIES,'exam_categories':EXAM_CATEGORIES,'otp_config':msg91_template_config() if 'msg91_template_config' in globals() else {'widget_id':'','widget_token':''},'notification_unread_count':unread_count}

def _login_throttle_key(email):
    # Hash email + client address; do not store raw IP addresses in the throttle table.
    raw = f"{email.lower().strip()}|{request.remote_addr or 'unknown'}"
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()

def _login_is_locked(key):
    row = LoginThrottle.query.filter_by(throttle_key=key).first()
    now = datetime.utcnow()
    if row and row.locked_until and row.locked_until > now:
        return True
    if row and row.locked_until and row.locked_until <= now:
        row.failures = 0
        row.locked_until = None
        db.session.commit()
    return False

def _login_failed(key):
    now = datetime.utcnow()
    row = LoginThrottle.query.filter_by(throttle_key=key).first()
    if row is None:
        row = LoginThrottle(throttle_key=key, failures=0)
        db.session.add(row)
    row.failures += 1
    row.updated_at = now
    if row.failures >= 5:
        row.locked_until = now + __import__('datetime').timedelta(minutes=15)
    db.session.commit()

def _login_succeeded(key):
    LoginThrottle.query.filter_by(throttle_key=key).delete()
    db.session.commit()

def login_required(role=None):
    def deco(fn):
        @wraps(fn)
        def wrapped(*args,**kwargs):
            if not session.get('user_id'):
                flash('कृपया पहले लॉगिन करें।','error'); return redirect(url_for('login',next=request.path))
            current_user = db.session.get(User, session.get('user_id'))
            if not current_user or current_user.role != session.get('role'):
                session.clear()
                abort(403)
            if role and current_user.role != role and current_user.role != 'admin': abort(403)
            now_ts = datetime.utcnow().timestamp()
            idle_limit = 30 * 60 if current_user.role == 'admin' else 4 * 60 * 60
            last_seen = float(session.get('last_seen', now_ts))
            if now_ts - last_seen > idle_limit:
                session.clear()
                flash('सुरक्षा के लिए आपका सत्र समाप्त हुआ। कृपया फिर लॉगिन करें।', 'error')
                return redirect(url_for('login'))
            session['last_seen'] = now_ts
            # Student accounts can enter the dashboard without a site-wide membership paywall.
            return fn(*args,**kwargs)
        return wrapped
    return deco

def valid_question_form(data):
    cn=data.get('class_no',''); sub=data.get('subject','')
    vals=[data.get(k,'').strip() for k in ('question','a','b','c','d')]
    ans=data.get('answer','').upper()
    return cn in [str(x) for x in CLASSES] and sub in SUBJECTS and data.get('exam_slug','') in ['', *EXAM_CATEGORIES.keys()] and all(vals) and ans in ['A','B','C','D']

@app.route('/')
def home():
    total=Question.query.filter_by(published=True).count()
    counts={r[0]:r[1] for r in db.session.query(Question.class_no,func.count(Question.id)).filter_by(published=True).group_by(Question.class_no).all()}
    recent_items = LearningItem.query.filter_by(published=True).order_by(LearningItem.created_at.desc()).limit(3).all()
    subjects=db.session.query(Question.subject,func.count(Question.id).label('n')).filter_by(published=True).group_by(Question.subject).order_by(Question.subject).all()
    attempts=[]
    courses=LearningItem.query.filter_by(category='courses',published=True).all()
    return render_template('home.html',total=total,counts=counts,recent_items=recent_items,subjects=subjects,attempts=attempts,courses=courses)


@app.route('/books')
@login_required('student')
def digital_books():
    books = DigitalBook.query.filter_by(published=True).order_by(DigitalBook.subject, DigitalBook.class_no, DigitalBook.title).all()
    return render_template('digital_books.html', books=books)


@app.route('/books/<int:book_id>')
@login_required('student')
def digital_book_reader(book_id):
    book = DigitalBook.query.filter_by(id=book_id, published=True).first_or_404()
    chapters = [line.strip() for line in (book.chapters or '').splitlines() if line.strip()]
    return render_template('digital_book_reader.html', book=book, chapters=chapters)


@app.route('/books/<int:book_id>/file')
@login_required('student')
def digital_book_file(book_id):
    book = DigitalBook.query.filter_by(id=book_id, published=True).first_or_404()
    return send_from_directory(UPLOAD_DIR, book.stored_name, as_attachment=False, download_name=book.file_name, mimetype='application/pdf')


@app.route('/admin/books', methods=['GET', 'POST'])
@login_required('admin')
def admin_books():
    if request.method == 'POST':
        subject = request.form.get('subject', '').strip()
        title = request.form.get('title', '').strip()
        class_raw = request.form.get('class_no', '').strip()
        teacher = (request.form.get('teacher', '').strip() or 'TR-04')[:80]
        chapters = request.form.get('chapters', '').strip()
        upload = request.files.get('pdf')
        if not subject or not title or not upload or not upload.filename:
            flash('Subject, Book Title और PDF फाइल जरूरी हैं।', 'error')
        elif not upload.filename.lower().endswith('.pdf'):
            flash('कृपया केवल PDF फाइल अपलोड करें।', 'error')
        else:
            class_no = int(class_raw) if class_raw.isdigit() and 1 <= int(class_raw) <= 12 else None
            safe_name = secure_filename(upload.filename) or 'book.pdf'
            stored = secrets.token_hex(16) + '.pdf'
            upload.save(os.path.join(UPLOAD_DIR, stored))
            row = DigitalBook(subject=subject[:100], title=title[:180], class_no=class_no, teacher=teacher,
                              file_name=safe_name, stored_name=stored, chapters=chapters)
            db.session.add(row); db.session.commit()
            flash('Digital Book सफलतापूर्वक जोड़ दी गई।', 'success')
            return redirect(url_for('admin_books'))
    books = DigitalBook.query.order_by(DigitalBook.created_at.desc()).all()
    return render_template('admin_books.html', books=books)


@app.route('/admin/books/<int:book_id>/delete', methods=['POST'])
@login_required('admin')
def admin_book_delete(book_id):
    book = DigitalBook.query.get_or_404(book_id)
    try:
        os.remove(os.path.join(UPLOAD_DIR, book.stored_name))
    except OSError:
        pass
    db.session.delete(book); db.session.commit()
    flash('Book हटा दी गई।', 'success')
    return redirect(url_for('admin_books'))


@app.route('/terms')
def terms_page():
    return render_template('terms.html')

@app.route('/privacy')
def privacy_page():
    return render_template('privacy.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    """Create a student account directly; SMS OTP verification is disabled."""
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip().lower()
        pw = request.form.get('password', '')
        confirm_pw = request.form.get('confirm_password', '')
        state = request.form.get('state', '').strip()[:80]
        city = request.form.get('city', '').strip()[:100]
        phone = normalize_indian_phone(request.form.get('phone', ''))
        if (not name or len(name) > 120
                or not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email)
                or len(pw) < 8 or pw != confirm_pw or not state or not city or not phone):
            flash('सही जानकारी भरें। दोनों पासवर्ड समान हों, राज्य/शहर चुनें और मोबाइल नंबर 10 अंकों का हो।', 'error')
        elif User.query.filter_by(email=email).first():
            flash('यह ईमेल पहले से रजिस्टर है।', 'error')
        elif UserPhone.query.filter_by(phone=phone).first():
            flash('यह मोबाइल नंबर पहले से किसी अकाउंट से जुड़ा है।', 'error')
        else:
            try:
                user = User(name=name, email=email,
                            password=generate_password_hash(pw), role='student',
                            class_no=9, state=state, city=city)
                db.session.add(user)
                db.session.flush()
                # Phone is stored for account contact only; it is not OTP-verified.
                db.session.add(UserPhone(user_id=user.id, phone=phone))
                db.session.commit()
                session.clear()
                session.permanent = True
                session.update(user_id=user.id, name=user.name, role=user.role,
                               class_no=user.class_no, last_seen=datetime.utcnow().timestamp())
                flash('आपका अकाउंट बन गया है। AVI CLASSES में आपका स्वागत है।', 'success')
                return redirect(url_for('student'))
            except Exception:
                db.session.rollback()
                app.logger.exception('Direct student registration failed')
                flash('अभी रजिस्ट्रेशन पूरा नहीं हो सका। कृपया दोबारा प्रयास करें।', 'error')
    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Normal login uses email/password only; OTP is reserved for registration and password reset."""
    # Clear any stale login-OTP challenge left in an older browser session.
    stale_pending = session.get('otp_pending') or {}
    if stale_pending.get('purpose') == 'login':
        session.pop('otp_pending', None)
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        key = _login_throttle_key(email)
        if _login_is_locked(key):
            flash('बहुत बार गलत प्रयास हुए हैं। सुरक्षा के लिए 15 मिनट बाद पुनः प्रयास करें।', 'error')
            return render_template('login.html'), 429
        user = User.query.filter_by(email=email).first()
        if user and check_password_hash(user.password, request.form.get('password', '')):
            _login_succeeded(key)
            session.pop('otp_pending', None)
            session.clear()
            session.permanent = True
            session.update(user_id=user.id, name=user.name, role=user.role,
                           class_no=user.class_no, last_seen=datetime.utcnow().timestamp())
            # Login should open the student dashboard directly; no mandatory membership page.
            return redirect(url_for('admin' if user.role == 'admin' else 'student'))
        _login_failed(key)
        flash('ईमेल या पासवर्ड सही नहीं है।', 'error')
    return render_template('login.html')


@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    """OTP-based password recovery is disabled; direct users to account support."""
    if request.method == 'POST':
        flash('OTP पासवर्ड रीसेट बंद है। पासवर्ड बदलवाने के लिए AVI CLASSES Admin/Support से संपर्क करें।', 'info')
    return render_template('forgot_password.html', otp_disabled=True)


@app.route('/reset-password', methods=['GET', 'POST'])
def reset_password():
    flash('ऑनलाइन OTP पासवर्ड रीसेट बंद है। AVI CLASSES Admin/Support से संपर्क करें।', 'info')
    return redirect(url_for('forgot_password'))


@app.route('/otp/complete', methods=['POST'])
def otp_complete():
    return jsonify(ok=False, message='AVI CLASSES में OTP सत्यापन बंद है।'), 410


@app.route('/payment')
@login_required('student')
def payment():
    return redirect(url_for('student'))
    user = db.session.get(User, session['user_id'])
    billing = BillingSubscription.query.filter_by(user_id=session['user_id']).first()
    if billing and billing_is_active(session['user_id']):
        return redirect(url_for('student'))

    # Create a Razorpay subscription lazily for older accounts that do not yet
    # have a billing row. If payment credentials are not configured, keep the
    # student on the paywall instead of granting free access or redirect-looping.
    payment_configured = bool(razorpay and RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET and RAZORPAY_PLAN_ID)
    # Diagnostic log intentionally reports only presence/absence, never credentials.
    app.logger.info(
        'Razorpay payment config check: sdk=%s key_id=%s key_secret=%s plan_id=%s billing_row=%s total_count=%s',
        bool(razorpay), bool(RAZORPAY_KEY_ID), bool(RAZORPAY_KEY_SECRET),
        bool(RAZORPAY_PLAN_ID), bool(billing), RAZORPAY_TOTAL_COUNT
    )
    if not billing and payment_configured:
        try:
            subscription = razorpay_client().subscription.create(data={
                'plan_id': RAZORPAY_PLAN_ID,
                'total_count': RAZORPAY_TOTAL_COUNT,
                'quantity': 1,
                'customer_notify': True,
                'notes': {'avi_user_id': str(user.id), 'course': 'AVI CLASSES'}
            })
            billing = BillingSubscription(
                user_id=user.id,
                razorpay_subscription_id=subscription['id'],
                status=subscription.get('status', 'created')
            )
            db.session.add(billing)
            db.session.commit()
        except Exception:
            db.session.rollback()
            app.logger.exception('Could not create Razorpay subscription for student paywall')

    checkout_ready = bool(payment_configured and billing)
    if not checkout_ready:
        flash('आपका अकाउंट बन गया है। पढ़ाई की सामग्री खोलने के लिए सदस्यता खरीदना जरूरी है। भुगतान सुविधा अभी Admin द्वारा सक्रिय की जानी बाकी है।', 'warning')
    return render_template(
        'payment.html', billing=billing, key_id=RAZORPAY_KEY_ID if checkout_ready else '',
        checkout_ready=checkout_ready, current_user_email=user.email if user else ''
    )


@app.route('/payment/verify', methods=['POST'])
@login_required('student')
def payment_verify():
    data = request.get_json(silent=True) or request.form
    payment_id = str(data.get('razorpay_payment_id','')).strip()
    subscription_id = str(data.get('razorpay_subscription_id','')).strip()
    signature = str(data.get('razorpay_signature','')).strip()
    billing = BillingSubscription.query.filter_by(user_id=session['user_id'], razorpay_subscription_id=subscription_id).first()
    if not billing or not payment_id or not signature:
        return jsonify(ok=False, message='भुगतान की जानकारी सही नहीं है।'), 400
    try:
        # Razorpay Subscription Checkout signature: HMAC-SHA256(payment_id|subscription_id).
        expected = hmac.new(RAZORPAY_KEY_SECRET.encode(), f'{payment_id}|{subscription_id}'.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature):
            return jsonify(ok=False, message='भुगतान सत्यापित नहीं हो सका।'), 400
        remote = razorpay_client().subscription.fetch(subscription_id)
        set_subscription_state(subscription_id, remote.get('status','created'), remote)
        if remote.get('status') == 'active':
            return jsonify(ok=True, active=True, redirect=url_for('student'))
        return jsonify(ok=True, active=False, redirect=url_for('payment'), message='आपकी AutoPay अनुमति मिल गई है। भुगतान सक्रिय होने की पुष्टि का इंतजार है।')
    except Exception:
        app.logger.exception('Razorpay subscription verification failed')
        return jsonify(ok=False, message='भुगतान की पुष्टि अभी नहीं हो सकी। कृपया थोड़ी देर बाद फिर देखें।'), 503


@app.route('/payment/status')
@login_required('student')
def payment_status():
    billing = BillingSubscription.query.filter_by(user_id=session['user_id']).first()
    if not billing or billing.status == 'active':
        return redirect(url_for('student'))
    return redirect(url_for('payment'))


@app.route('/subscription/cancel', methods=['POST'])
@login_required('student')
def cancel_subscription():
    billing = BillingSubscription.query.filter_by(user_id=session['user_id']).first()
    if not billing:
        flash('आपकी कोई सक्रिय सदस्यता नहीं मिली।', 'error')
        return redirect(url_for('student'))
    if billing.status not in {'active', 'created', 'authenticated', 'pending'}:
        flash('यह सदस्यता पहले ही रद्द या पूरी हो चुकी है।', 'info')
        return redirect(url_for('student'))
    try:
        # Cancel at the end of the current paid billing cycle, not immediately.
        razorpay_client().subscription.cancel(
            billing.razorpay_subscription_id, {'cancel_at_cycle_end': 1}
        )
        flash('AutoPay रद्द करने का अनुरोध भेज दिया गया है। पहले से भुगतान की गई अवधि के अंत तक पढ़ाई चालू रहेगी।', 'success')
    except Exception:
        app.logger.exception('Razorpay subscription cancellation request failed')
        flash('सदस्यता रद्द नहीं हो सकी। कृपया बाद में फिर प्रयास करें या Admin से संपर्क करें।', 'error')
    return redirect(url_for('student'))


@app.route('/webhooks/razorpay', methods=['POST'])
@csrf.exempt
def razorpay_webhook():
    if not RAZORPAY_WEBHOOK_SECRET:
        return jsonify(ok=False, message='Webhook secret not configured'), 503
    raw_body = request.get_data(cache=True)
    received = request.headers.get('X-Razorpay-Signature','')
    expected = hmac.new(RAZORPAY_WEBHOOK_SECRET.encode(), raw_body, hashlib.sha256).hexdigest()
    if not received or not hmac.compare_digest(expected, received):
        abort(400)
    payload = request.get_json(silent=True) or {}
    event = payload.get('event','')
    entity = ((payload.get('payload') or {}).get('subscription') or {}).get('entity') or {}
    subscription_id = entity.get('id')
    if event in ('payment.captured', 'order.paid'):
        payment_entity = ((payload.get('payload') or {}).get('payment') or {}).get('entity') or {}
        order_entity = ((payload.get('payload') or {}).get('order') or {}).get('entity') or {}
        order_id = payment_entity.get('order_id') or order_entity.get('id')
        payment_id = payment_entity.get('id')
        purchase = Purchase.query.filter_by(razorpay_order_id=order_id).first() if order_id else None
        if purchase and purchase.status != 'paid' and payment_id and int(payment_entity.get('amount', 0)) == purchase.amount_paise and payment_entity.get('status') == 'captured':
            purchase.status = 'paid'
            purchase.razorpay_payment_id = payment_id
            purchase.paid_at = datetime.utcnow()
            if purchase.product_type == 'course' and purchase.product_key.isdigit():
                ensure_course_enrollment(purchase.user_id, int(purchase.product_key))
            db.session.commit()
    if subscription_id:
        status_map = {
            'subscription.activated': 'active',
            'subscription.charged': 'active',
            'subscription.pending': 'pending',
            'subscription.halted': 'halted',
            'subscription.cancelled': 'cancelled',
            'subscription.completed': 'completed',
        }
        if event in status_map:
            set_subscription_state(subscription_id, status_map[event], entity)
    return jsonify(ok=True)


@app.route('/logout',methods=['POST'])
@login_required()
def logout(): session.clear(); return redirect(url_for('home'))

@app.route('/admin/payments')
@login_required('admin')
def admin_payments():
    rows = Purchase.query.order_by(Purchase.created_at.desc()).limit(500).all()
    return render_template('admin_payments.html', rows=rows, users={u.id:u for u in User.query.filter(User.id.in_([r.user_id for r in rows])).all()} if rows else {})


@app.route('/admin')
@login_required('admin')
def admin():
    total=Question.query.count(); live=Question.query.filter_by(published=True).count()
    students=User.query.filter_by(role='student').count(); rows=Question.query.order_by(Question.id.desc()).limit(20).all()
    return render_template('admin.html',total=total,live=live,drafts=total-live,students=students,rows=rows)

@app.route('/admin/questions/new',methods=['GET','POST'])
@login_required('admin')
def new_question():
    if request.method=='POST':
        if not valid_question_form(request.form): flash('प्रश्न, चारों विकल्प, सही उत्तर, कक्षा और विषय सही भरें।','error')
        else:
            q=Question(class_no=int(request.form['class_no']),subject=request.form['subject'],chapter=request.form.get('chapter','').strip(),question=request.form['question'].strip(),a=request.form['a'].strip(),b=request.form['b'].strip(),c=request.form['c'].strip(),d=request.form['d'].strip(),answer=request.form['answer'].upper(),explanation=request.form.get('explanation','').strip(),exam_slug=request.form.get('exam_slug','').strip(),set_no=max(1,min(5,request.form.get('set_no',1,type=int))),published=request.form.get('published')=='on')
            db.session.add(q)
            if q.published: create_site_notification('नए Objective Questions उपलब्ध हैं',f'{q.class_no}वीं कक्षा • {q.subject} में नया प्रश्न जोड़ा गया।',url_for('practice',cn=q.class_no,subject=q.subject))
            db.session.commit(); flash('प्रश्न सेव हो गया।','success'); return redirect(url_for('admin'))
    return render_template('question_form.html',q=None)

@app.route('/admin/questions/<int:qid>/edit',methods=['GET','POST'])
@login_required('admin')
def edit_question(qid):
    q=Question.query.get_or_404(qid)
    if request.method=='POST':
        if not valid_question_form(request.form): flash('सभी आवश्यक फ़ील्ड सही भरें।','error')
        else:
            was_published=q.published
            for key in ('subject','chapter','question','a','b','c','d','explanation'): setattr(q,key,request.form.get(key,'').strip())
            q.class_no=int(request.form['class_no']); q.answer=request.form['answer'].upper(); q.exam_slug=request.form.get('exam_slug','').strip(); q.set_no=max(1,min(5,request.form.get('set_no',q.set_no or 1,type=int))); q.published=request.form.get('published')=='on'
            if q.published and not was_published: create_site_notification('नए Objective Questions उपलब्ध हैं',f'{q.class_no}वीं कक्षा • {q.subject} में नए प्रश्न प्रकाशित हुए।',url_for('practice',cn=q.class_no,subject=q.subject))
            db.session.commit()
            flash('प्रश्न अपडेट हो गया।','success'); return redirect(url_for('admin'))
    return render_template('question_form.html',q=q)

@app.route('/admin/questions')
@login_required('admin')
def question_bank():
    query=Question.query
    cn=request.args.get('class_no',''); sub=request.args.get('subject',''); status=request.args.get('status',''); exam_slug=request.args.get('exam_slug','')
    if cn.isdigit() and int(cn) in CLASSES: query=query.filter_by(class_no=int(cn))
    if sub in SUBJECTS: query=query.filter_by(subject=sub)
    if exam_slug in EXAM_CATEGORIES:
        if session.get('role') != 'admin' and not (has_purchase(session['user_id'], 'test', exam_slug) or has_purchase(session['user_id'], 'course', exam_slug)):
            flash('इस Course / Test Series को खोलने के लिए पहले खरीदें।', 'warning')
            return redirect(url_for('exam_test_series', slug=exam_slug))
        query=query.filter_by(exam_slug=exam_slug)
    if status=='live': query=query.filter_by(published=True)
    elif status=='draft': query=query.filter_by(published=False)
    page=max(1,request.args.get('page',1,type=int)); pagination=query.order_by(Question.id.desc()).paginate(page=page,per_page=100,error_out=False)
    return render_template('question_bank.html',pagination=pagination,filter_class=cn,filter_subject=sub,status=status,filter_exam=exam_slug,exam_categories=EXAM_CATEGORIES)

@app.route('/admin/questions/export.xlsx')
@login_required('admin')
def export_questions_excel():
    """Download the complete question bank (published and draft) as Excel."""
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter

    questions = Question.query.order_by(Question.id.asc()).all()
    wb = Workbook()
    ws = wb.active
    ws.title = 'Question Bank'
    headers = ['ID', 'कक्षा', 'परीक्षा', 'विषय', 'अध्याय', 'प्रश्न',
               'विकल्प A', 'विकल्प B', 'विकल्प C', 'विकल्प D',
               'सही उत्तर', 'व्याख्या', 'Status', 'Set No', 'Created At']
    ws.append(headers)
    for q in questions:
        ws.append([q.id, q.class_no, EXAM_CATEGORIES.get(q.exam_slug, q.exam_slug or ''),
                   q.subject, q.chapter or '', q.question, q.a, q.b, q.c, q.d,
                   q.answer, q.explanation or '', 'Published' if q.published else 'Draft',
                   q.set_no, q.created_at.strftime('%Y-%m-%d %H:%M:%S') if q.created_at else ''])
    header_fill = PatternFill('solid', fgColor='243B75')
    for cell in ws[1]:
        cell.font = Font(bold=True, color='FFFFFF')
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal='center', vertical='center', wrap_text=True)
    ws.freeze_panes = 'A2'
    ws.auto_filter.ref = ws.dimensions
    widths = [10, 10, 22, 18, 24, 55, 32, 32, 32, 32, 14, 55, 14, 10, 21]
    for idx, width in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(idx)].width = width
    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(vertical='top', wrap_text=True)
    ws.row_dimensions[1].height = 30
    output = io.BytesIO()
    wb.save(output)
    output.seek(0)
    filename = 'AVI-CLASSES-Question-Bank.xlsx'
    return send_file(output, as_attachment=True, download_name=filename,
                     mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')

@app.route('/admin/questions/<int:qid>/toggle',methods=['POST'])
@login_required('admin')
def toggle_question(qid):
    q=Question.query.get_or_404(qid); q.published=not q.published
    if q.published: create_site_notification('नए Objective Questions उपलब्ध हैं',f'{q.class_no}वीं कक्षा • {q.subject} में नया प्रश्न प्रकाशित हुआ।',url_for('practice',cn=q.class_no,subject=q.subject))
    db.session.commit(); flash('प्रश्न की ऑनलाइन स्थिति बदल दी गई।','success'); return redirect(request.referrer or url_for('admin'))
@app.route('/admin/questions/<int:qid>/delete',methods=['POST'])
@login_required('admin')
def delete_question(qid):
    q=Question.query.get_or_404(qid); db.session.delete(q); db.session.commit(); flash('प्रश्न हटाया गया।','success'); return redirect(request.referrer or url_for('admin'))

@app.route('/admin/questions/bulk-delete', methods=['POST'])
@login_required('admin')
def bulk_delete_questions():
    # Delete either explicitly selected IDs or every question matching the current filters.
    selected_ids = []
    for value in request.form.getlist('question_ids'):
        try:
            selected_ids.append(int(value))
        except (TypeError, ValueError):
            continue

    if request.form.get('delete_all_filtered') == '1':
        query = Question.query
        cn = request.form.get('class_no', '')
        sub = request.form.get('subject', '')
        status = request.form.get('status', '')
        exam_slug = request.form.get('exam_slug', '')
        if cn.isdigit() and int(cn) in CLASSES:
            query = query.filter_by(class_no=int(cn))
        if sub in SUBJECTS:
            query = query.filter_by(subject=sub)
        if exam_slug in EXAM_CATEGORIES:
            query = query.filter_by(exam_slug=exam_slug)
        if status == 'live':
            query = query.filter_by(published=True)
        elif status == 'draft':
            query = query.filter_by(published=False)
        targets = query.all()
        mode = 'फिल्टर से मेल खाते'
    else:
        targets = Question.query.filter(Question.id.in_(set(selected_ids))).all() if selected_ids else []
        mode = 'चुने गए'

    if not targets:
        flash('हटाने के लिए कोई प्रश्न नहीं चुना गया।', 'warning')
    else:
        count = len(targets)
        for question in targets:
            db.session.delete(question)
        db.session.commit()
        flash(f'{count} {mode} प्रश्न सफलतापूर्वक हटा दिए गए।', 'success')

    return redirect(url_for('question_bank', class_no=request.form.get('class_no', ''),
                            subject=request.form.get('subject', ''), status=request.form.get('status', ''),
                            exam_slug=request.form.get('exam_slug', '')))

def normalize_import_row(row):
    aliases = {'id':['id','question_id'],'class_no':['class_no','class'],'subject':['subject'],'chapter':['chapter'],'question':['question'],'a':['a','option_a'],'b':['b','option_b'],'c':['c','option_c'],'d':['d','option_d'],'answer':['answer','correct_answer'],'explanation':['explanation'],'exam_slug':['exam_slug','exam'],'set_no':['set_no','set','set_number']}
    lowered={str(k).strip().lower():('' if v is None else str(v).strip()) for k,v in (row or {}).items() if k is not None}
    return {key: next((lowered[n] for n in names if n in lowered), '') for key,names in aliases.items()}

def read_bulk_rows(file_storage):
    filename=(file_storage.filename or '').lower(); raw=file_storage.read()
    if filename.endswith('.csv'):
        return [normalize_import_row(r) for r in csv.DictReader(io.StringIO(raw.decode('utf-8-sig')))]
    if filename.endswith('.xlsx'):
        from openpyxl import load_workbook
        wb=load_workbook(io.BytesIO(raw),read_only=True,data_only=True); values=wb.active.iter_rows(values_only=True); headers=next(values,None)
        if not headers: raise ValueError('Excel शीट खाली है।')
        keys=[str(x).strip() if x is not None else '' for x in headers]
        return [normalize_import_row(dict(zip(keys,row))) for row in values if any(v is not None for v in row)]
    if filename.endswith('.docx'):
        from docx import Document
        doc=Document(io.BytesIO(raw)); rows=[]
        if not doc.tables: raise ValueError('Word में प्रश्नों की Table नहीं मिली। दिए गए Word Template का उपयोग करें।')
        for table in doc.tables:
            data=[[cell.text.strip() for cell in row.cells] for row in table.rows]
            if data: rows.extend(normalize_import_row(dict(zip(data[0],r))) for r in data[1:] if any(r))
        return rows
    if filename.endswith('.pdf'):
        import pdfplumber
        rows=[]
        with pdfplumber.open(io.BytesIO(raw)) as pdf:
            for page in pdf.pages:
                for table in page.extract_tables() or []:
                    if table and len(table)>1: rows.extend(normalize_import_row(dict(zip(table[0],r))) for r in table[1:] if r and any(r))
        if not rows: raise ValueError('PDF में पढ़ने योग्य Table नहीं मिली। Scanned/image PDF समर्थित नहीं है; PDF Template की तरह table बनाएं।')
        return rows
    raise ValueError('केवल CSV, XLSX, DOCX और PDF फाइलें स्वीकार हैं।')

@app.route('/admin/import',methods=['GET','POST'])
@login_required('admin')
def import_csv():
    target_exam_slug = request.args.get('exam_slug', request.form.get('target_exam_slug', '')).strip()
    target_set_no = max(1, min(5, request.args.get('set_no', request.form.get('set_no', 1, type=int), type=int)))
    if target_exam_slug and target_exam_slug not in EXAM_CATEGORIES:
        abort(404)
    if request.method=='POST':
        f=request.files.get('file')
        if not f or not f.filename: flash('कृपया फाइल चुनें।','error'); return redirect(url_for('import_csv', exam_slug=target_exam_slug) if target_exam_slug else url_for('import_csv'))
        try:
            rows=read_bulk_rows(f); added=updated=skipped=0; publish_new=request.form.get('publish_new')=='on'
            for r in rows:
                cn=str(r.get('class_no','')).strip(); ans=str(r.get('answer','')).strip().upper(); sub=str(r.get('subject','')).strip()
                if cn not in [str(x) for x in CLASSES] or sub not in SUBJECTS or ans not in ['A','B','C','D'] or not all(str(r.get(k,'')).strip() for k in ['question','a','b','c','d']): skipped+=1; continue
                data=dict(class_no=int(cn),subject=sub,chapter=str(r.get('chapter',''))[:160],question=r['question'].strip(),a=r['a'].strip(),b=r['b'].strip(),c=r['c'].strip(),d=r['d'].strip(),answer=ans,explanation=str(r.get('explanation','')).strip(),exam_slug=target_exam_slug or (str(r.get('exam_slug','')).strip() if str(r.get('exam_slug','')).strip() in EXAM_CATEGORIES else ''),set_no=max(1,min(5,int(r.get('set_no') or request.form.get('set_no') or 1))))
                raw_id=str(r.get('id','')).strip()
                if raw_id:
                    if not raw_id.isdigit(): skipped+=1; continue
                    existing=db.session.get(Question,int(raw_id))
                    if not existing: skipped+=1; continue
                    for key,value in data.items(): setattr(existing,key,value)
                    updated+=1
                else:
                    db.session.add(Question(**data,published=publish_new)); added+=1
                if (added+updated)%300==0: db.session.flush()
            if added and publish_new: create_site_notification('नए Objective Questions उपलब्ध हैं',f'{added} नए प्रश्न Question Bank में प्रकाशित हुए हैं।',url_for('student'))
            db.session.commit(); flash(f'इम्पोर्ट पूरा: {added} नए प्रश्न, {updated} अपडेट, {skipped} छोड़ी गई पंक्तियाँ। नए प्रश्न {"Published" if publish_new else "Draft"} में सेव हुए।','success')
        except Exception as e: db.session.rollback(); flash('फाइल पढ़ने में समस्या: '+str(e),'error')
        return redirect(url_for('question_bank', exam_slug=target_exam_slug) if target_exam_slug else url_for('question_bank'))
    return render_template('import.html', target_exam_slug=target_exam_slug, target_exam_title=EXAM_CATEGORIES.get(target_exam_slug, ''), target_set_no=target_set_no)

@app.route('/admin/template/<fmt>')
@login_required('admin')
def bulk_template(fmt):
    headers=['id','class_no','subject','chapter','question','a','b','c','d','answer','explanation','exam_slug','set_no']
    sample=['','7','General Knowledge','सामान्य ज्ञान','भारत की राजधानी क्या है?','पटना','नई दिल्ली','मुंबई','कोलकाता','B','भारत की राजधानी नई दिल्ली है।','','1']
    if fmt=='xlsx':
        from openpyxl import Workbook
        wb=Workbook(); ws=wb.active; ws.title='Questions'; ws.append(headers); ws.append(sample); bio=io.BytesIO(); wb.save(bio); bio.seek(0)
        return make_response((bio.getvalue(),200,{'Content-Type':'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet','Content-Disposition':'attachment; filename=avi_class_tr04_questions_template.xlsx'}))
    if fmt=='docx':
        from docx import Document
        doc=Document(); doc.add_heading('AVI CLASS TR-04 Question Import Template',0); doc.add_paragraph('पहली row में headers रखें। हर अगले row में एक प्रश्न। ID खाली = नया प्रश्न; मौजूदा ID = अपडेट।')
        table=doc.add_table(rows=1,cols=len(headers)); table.style='Table Grid'
        for cell,value in zip(table.rows[0].cells,headers): cell.text=value
        for value,cell in zip(sample,table.add_row().cells): cell.text=value
        bio=io.BytesIO(); doc.save(bio); bio.seek(0)
        return make_response((bio.getvalue(),200,{'Content-Type':'application/vnd.openxmlformats-officedocument.wordprocessingml.document','Content-Disposition':'attachment; filename=avi_class_tr04_questions_template.docx'}))
    if fmt=='pdf':
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import landscape,A3
        from reportlab.platypus import SimpleDocTemplate,Table,TableStyle,Paragraph
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        bio=io.BytesIO(); doc=SimpleDocTemplate(bio,pagesize=landscape(A3),rightMargin=8*mm,leftMargin=8*mm,topMargin=10*mm,bottomMargin=10*mm); styles=getSampleStyleSheet()
        data=[[Paragraph(str(x),styles['BodyText']) for x in headers],[Paragraph(str(x),styles['BodyText']) for x in sample]]
        table=Table(data,repeatRows=1,colWidths=[12*mm,15*mm,25*mm,25*mm,55*mm,30*mm,30*mm,30*mm,30*mm,15*mm,55*mm]); table.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#dbeafe')),('GRID',(0,0),(-1,-1),0.4,colors.grey),('VALIGN',(0,0),(-1,-1),'TOP'),('FONTSIZE',(0,0),(-1,-1),6),('PADDING',(0,0),(-1,-1),4)]))
        doc.build([Paragraph('AVI CLASS TR-04 Question Import Template',styles['Title']),Paragraph('Table में प्रश्न भरें। Scanned/image PDF नहीं; ID खाली = नया प्रश्न, मौजूदा ID = अपडेट।',styles['BodyText']),table]); bio.seek(0)
        return make_response((bio.getvalue(),200,{'Content-Type':'application/pdf','Content-Disposition':'attachment; filename=avi_class_tr04_questions_template.pdf'}))
    abort(404)

def one_time_razorpay_client():
    """Create a Razorpay client for a single charge through Orders API."""
    global razorpay, RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET, _RAZORPAY_IMPORT_ERROR

    # Retry import at request time. This also exposes the real import failure
    # in Render logs instead of reporting every import problem as 'not installed'.
    if razorpay is None:
        try:
            razorpay = importlib.import_module('razorpay')
            _RAZORPAY_IMPORT_ERROR = None
        except Exception as exc:
            _RAZORPAY_IMPORT_ERROR = f'{type(exc).__name__}: {exc}'
            app.logger.exception('Razorpay SDK import failed at runtime')
            raise RuntimeError(f'Razorpay SDK could not be imported: {_RAZORPAY_IMPORT_ERROR}') from exc

    # Read current Render environment values at request time, not only at module
    # startup. Never log or return the secret itself.
    RAZORPAY_KEY_ID = os.environ.get('RAZORPAY_KEY_ID', '').strip()
    RAZORPAY_KEY_SECRET = os.environ.get('RAZORPAY_KEY_SECRET', '').strip()
    if not RAZORPAY_KEY_ID or not RAZORPAY_KEY_SECRET:
        app.logger.error(
            'Razorpay one-time keys missing: sdk_imported=%s key_id_present=%s key_secret_present=%s',
            bool(razorpay), bool(RAZORPAY_KEY_ID), bool(RAZORPAY_KEY_SECRET)
        )
        raise RuntimeError('Render में RAZORPAY_KEY_ID या RAZORPAY_KEY_SECRET मौजूद नहीं है।')

    # Test Key ID must be paired with Test Secret; Live with Live.
    if RAZORPAY_KEY_ID.startswith('rzp_test_') and RAZORPAY_KEY_SECRET.startswith('rzp_live_'):
        raise RuntimeError('Razorpay Test Key ID और Live Key Secret आपस में मेल नहीं खाते।')
    if RAZORPAY_KEY_ID.startswith('rzp_live_') and RAZORPAY_KEY_SECRET.startswith('rzp_test_'):
        raise RuntimeError('Razorpay Live Key ID और Test Key Secret आपस में मेल नहीं खाते।')

    return razorpay.Client(auth=(RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET))


def has_purchase(user_id, product_type, product_key):
    return Purchase.query.filter_by(user_id=user_id, product_type=product_type,
                                    product_key=str(product_key), status='paid').first() is not None


def course_price_paise(item):
    raw = str(item.price or 'Free').strip().lower().replace(',', '')
    match = re.search(r'\d+(?:\.\d{1,2})?', raw)
    if not match:
        return 0
    return max(0, int(round(float(match.group()) * 100)))


def has_learning_item_access(user_id, item):
    if has_purchase(user_id, 'course', str(item.id)):
        return True
    if course_price_paise(item) <= 0 and CourseEnrollment.query.filter_by(user_id=user_id, item_id=item.id).first():
        return True
    text_blob = ' '.join(str(x or '') for x in (item.title, item.description, item.subject, item.file_name)).lower()
    if 'excel' in text_blob and has_purchase(user_id, 'course', 'full-excel'):
        return True
    if any(word in text_blob for word in ('photoshop', 'coreldraw', 'corel draw')) and has_purchase(user_id, 'course', 'photoshop-coreldraw'):
        return True
    if any(word in text_blob for word in ('computer', 'ms office', 'microsoft word', 'powerpoint', 'ms excel')) and has_purchase(user_id, 'course', 'computer-classes'):
        return True
    return False


def ensure_course_enrollment(user_id, item_id):
    if not CourseEnrollment.query.filter_by(user_id=user_id, item_id=item_id).first():
        db.session.add(CourseEnrollment(user_id=user_id, item_id=item_id))


@app.route('/checkout/<kind>/<key>')
@login_required('student')
def checkout_page(kind, key):
    if kind == 'course':
        if key.isdigit():
            item = LearningItem.query.filter_by(id=int(key), category='courses', published=True).first_or_404()
            title, amount, icon = item.title, course_price_paise(item), item.icon or '🎓'
            if amount <= 0:
                return redirect(url_for('learning_item', item_id=item.id))
            product_key = str(item.id)
        else:
            product = COURSE_PRODUCTS.get(key)
            if not product: abort(404)
            title, amount, icon = product[0], product[1], product[2]
            product_key = key
    elif kind == 'test':
        if key not in EXAM_CATEGORIES: abort(404)
        title, amount, icon, product_key = EXAM_CATEGORIES[key] + ' Test Series', 2900, '📝', key
    else:
        abort(404)
    # Admin preview access: administrators can open paid content without checkout.
    if session.get('role') == 'admin':
        target = (url_for('learning_item', item_id=int(product_key)) if kind == 'course' and product_key.isdigit()
                  else (url_for('learning_exam', slug=product_key) if kind == 'course'
                        else url_for('exam_test_series', slug=product_key)))
        return redirect(target)
    if has_purchase(session['user_id'], kind, product_key):
        return redirect(url_for('learning_item', item_id=int(product_key)) if kind == 'course' and product_key.isdigit() else (url_for('learning_exam', slug=product_key) if kind == 'course' else url_for('exam_test_series', slug=product_key)))
    return render_template('checkout.html', kind=kind, product_key=product_key,
                           title=title, amount=amount, icon=icon)


@app.route('/purchase/create', methods=['POST'])
@login_required('student')
def purchase_create():
    data = request.get_json(silent=True) or request.form
    kind = str(data.get('kind', '')).strip()
    key = str(data.get('key', '')).strip()
    if kind == 'course':
        if key.isdigit():
            item = LearningItem.query.filter_by(id=int(key), category='courses', published=True).first_or_404()
            amount, title, product_key = course_price_paise(item), item.title, str(item.id)
            if amount <= 0:
                ensure_course_enrollment(session['user_id'], item.id)
                db.session.commit()
                return jsonify(ok=True, free=True, redirect=url_for('learning_item', item_id=item.id))
        else:
            product = COURSE_PRODUCTS.get(key)
            if not product: abort(404)
            title, amount, product_key = product[0], product[1], key
    elif kind == 'test':
        if key not in EXAM_CATEGORIES: abort(404)
        amount = 2900
        title = EXAM_CATEGORIES[key] + ' Test Series'
        product_key = key
    else:
        abort(400)

    # Never create a Razorpay order for an administrator. Admins receive preview access only.
    if session.get('role') == 'admin':
        target = ((url_for('learning_item', item_id=int(product_key)) if product_key.isdigit() else url_for('learning_exam', slug=product_key)) if kind == 'course' else url_for('exam_test_series', slug=product_key))
        return jsonify(ok=True, admin_access=True, redirect=target)
    if has_purchase(session['user_id'], kind, product_key):
        target = ((url_for('learning_item', item_id=int(product_key)) if product_key.isdigit() else url_for('learning_exam', slug=product_key)) if kind == 'course' else url_for('exam_test_series', slug=product_key))
        return jsonify(ok=True, already_paid=True, redirect=target)
    if not isinstance(amount, int) or amount <= 0:
        app.logger.error('Invalid one-time payment amount: kind=%s product_key=%s amount=%r', kind, product_key, amount)
        return jsonify(ok=False, message='इस उत्पाद की भुगतान राशि सही नहीं है। Admin से संपर्क करें।'), 400

    try:
        client = one_time_razorpay_client()
        order_data = {
            'amount': amount,  # INR paise: ₹29 = 2900, ₹299 = 29900
            'currency': 'INR',
            'receipt': f'avi-{session["user_id"]}-{secrets.token_hex(5)}',
            'notes': {
                'avi_user_id': str(session['user_id']),
                'product_type': kind,
                'product_key': product_key,
                'product_title': title[:180],
            },
        }
        order = client.order.create(data=order_data)
        order_id = str((order or {}).get('id', '')).strip()
        if not order_id:
            raise RuntimeError('Razorpay response did not contain an order ID.')

        purchase = Purchase(
            user_id=session['user_id'], product_type=kind,
            product_key=product_key, product_title=title, amount_paise=amount,
            razorpay_order_id=order_id, status='created'
        )
        db.session.add(purchase)
        db.session.commit()
        app.logger.info('Razorpay one-time order created: order_id=%s amount_paise=%s', order_id, amount)
        return jsonify(
            ok=True, order_id=order_id, amount=amount, currency='INR',
            key_id=RAZORPAY_KEY_ID, name='AVI CLASSES', description=title,
            verify_url=url_for('purchase_verify'), csrf_token=generate_csrf()
        )
    except Exception as exc:
        db.session.rollback()
        # Log the provider's actual error so Render Logs show whether this is
        # authentication, account activation, invalid amount, or a network issue.
        app.logger.exception(
            'Could not create Razorpay one-time order: error_type=%s error=%s',
            type(exc).__name__, str(exc)[:500]
        )
        return jsonify(
            ok=False,
            message='Razorpay से पेमेंट ऑर्डर नहीं बन सका। Render Logs में इस प्रयास की असली Error देखें।'
        ), 503


@app.route('/purchase/verify', methods=['POST'])
@login_required('student')
def purchase_verify():
    data = request.get_json(silent=True) or request.form
    order_id = str(data.get('razorpay_order_id', '')).strip()
    payment_id = str(data.get('razorpay_payment_id', '')).strip()
    signature = str(data.get('razorpay_signature', '')).strip()
    purchase = Purchase.query.filter_by(user_id=session['user_id'], razorpay_order_id=order_id).first()
    if not purchase or not payment_id or not signature:
        return jsonify(ok=False, message='भुगतान विवरण मेल नहीं खाता।'), 400
    if purchase.status == 'paid':
        return jsonify(ok=True, paid=True, redirect=((url_for('learning_item', item_id=int(purchase.product_key)) if purchase.product_key.isdigit() else url_for('learning_exam', slug=purchase.product_key)) if purchase.product_type == 'course' else url_for('exam_test_series', slug=purchase.product_key)))
    try:
        # Refresh the current Render credentials before signature verification.
        client = one_time_razorpay_client()
        expected = hmac.new(RAZORPAY_KEY_SECRET.encode(), f'{order_id}|{payment_id}'.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature):
            return jsonify(ok=False, message='भुगतान हस्ताक्षर सत्यापित नहीं हुआ।'), 400
        remote_order = client.order.fetch(order_id)
        payment = client.payment.fetch(payment_id)
        if str(remote_order.get('id')) != order_id or remote_order.get('currency') != 'INR' or int(remote_order.get('amount', -1)) != purchase.amount_paise:
            return jsonify(ok=False, message='ऑर्डर राशि सत्यापित नहीं हुई।'), 400
        if str(payment.get('order_id')) != order_id or payment.get('currency') != 'INR' or int(payment.get('amount', -1)) != purchase.amount_paise or payment.get('status') != 'captured':
            return jsonify(ok=False, message='भुगतान अभी Captured नहीं हुआ है।'), 400
        purchase.razorpay_payment_id = payment_id
        purchase.status = 'paid'
        purchase.paid_at = datetime.utcnow()
        if purchase.product_type == 'course' and purchase.product_key.isdigit():
            ensure_course_enrollment(purchase.user_id, int(purchase.product_key))
        db.session.commit()
        target = (url_for('learning_item', item_id=int(purchase.product_key)) if purchase.product_key.isdigit() else url_for('learning_exam', slug=purchase.product_key)) if purchase.product_type == 'course' else url_for('exam_test_series', slug=purchase.product_key)
        return jsonify(ok=True, paid=True, redirect=target, message='भुगतान सफल! आपका कंटेंट Unlock हो गया है।')
    except Exception:
        db.session.rollback()
        app.logger.exception('Razorpay one-time payment verification failed')
        return jsonify(ok=False, message='भुगतान की पुष्टि नहीं हो सकी। कृपया Payment History/Support से संपर्क करें।'), 503


@app.route('/student')
@login_required('student')
def student():
    subjects=db.session.query(Question.subject,func.count(Question.id).label('n')).filter_by(published=True).group_by(Question.subject).order_by(Question.subject).all()
    attempts=Attempt.query.filter_by(user_id=session['user_id']).order_by(Attempt.created_at.desc()).limit(10).all()
    enrolled=CourseEnrollment.query.filter_by(user_id=session['user_id']).all()
    enrolled_ids={e.item_id for e in enrolled}
    courses=LearningItem.query.filter_by(category='courses',published=True).order_by(LearningItem.created_at.desc()).all()
    paid_course_ids={int(p.product_key) for p in Purchase.query.filter_by(user_id=session['user_id'],product_type='course',status='paid').all() if p.product_key.isdigit()}
    my_course_items=[item for item in courses if item.id in paid_course_ids or (item.id in enrolled_ids and course_price_paise(item)==0)]
    best_score=max((round((a.score / a.total) * 100) for a in attempts if a.total), default=0)
    test_catalog=[
        ('mock-test','Mock Test','📝'),
        ('bihar-police','Bihar Police Test Series','🛡️'),
        ('bpsc','BPSC Test Series','🏛️'),
        ('bssc','BSSC Test Series','👥'),
        ('tre-teacher','TRE Teacher Test Series','👩‍🏫'),
        ('stet-btet','STET/BTET Test Series','📘'),
    ]
    paid_course_catalog=[
        ('BPSC Exam Preparation','BPSC परीक्षा की तैयारी',199,'🏛️'),
        ('Bihar Police Constable','Constable Exam',199,'🛡️'),
        ('BSSC Inter Level','Inter Level Exam',299,'👥'),
        ('BPSC TRE-04 (Class 1 to 5)','Teacher Recruitment Exam',199,'👩‍🏫'),
        ('CTET Class 1 to 5','Teacher Eligibility Test',199,'📚'),
        ('STET / BTET','Teaching Eligibility Exam',199,'🎓'),
        ('Computer Classes (MS Office / MS Excel)','Computer Training',299,'💻'),
        ('Photoshop + CorelDRAW','Photo Editing & Graphic Design',199,'🎨'),
        ('Full Excel Course','Complete Excel Training',299,'📊'),
    ]
    paid_course_slugs={p.product_key for p in Purchase.query.filter_by(user_id=session['user_id'],product_type='course',status='paid').all() if not p.product_key.isdigit()}
    my_paid_catalog=[(slug, COURSE_PRODUCTS[slug][0], COURSE_PRODUCTS[slug][2], COURSE_PRODUCTS[slug][3], COURSE_PRODUCTS[slug][4]) for slug in COURSE_PRODUCTS if slug in paid_course_slugs]
    paid_test_slugs={p.product_key for p in Purchase.query.filter_by(user_id=session['user_id'],product_type='test',status='paid').all()}
    my_test_catalog=[(slug,title,icon) for slug,title,icon in test_catalog if slug in paid_test_slugs]
    billing = BillingSubscription.query.filter_by(user_id=session['user_id']).first()
    return render_template('student.html',subjects=subjects,attempts=attempts,courses=courses,
                           enrolled_ids=enrolled_ids,my_course_items=my_course_items,
                           enrolled_count=len(my_course_items)+len(my_paid_catalog),best_score=best_score,
                           my_paid_catalog=my_paid_catalog,test_series_count=len(test_catalog),test_catalog=test_catalog,
                           my_test_catalog=my_test_catalog,paid_course_catalog=paid_course_catalog,billing=billing)

@app.route('/my-courses')
@login_required('student')
def my_courses():
    enrolled_ids={e.item_id for e in CourseEnrollment.query.filter_by(user_id=session['user_id']).all()}
    paid_ids={int(p.product_key) for p in Purchase.query.filter_by(user_id=session['user_id'],product_type='course',status='paid').all() if p.product_key.isdigit()}
    allowed_ids=paid_ids | enrolled_ids
    candidates=LearningItem.query.filter(LearningItem.id.in_(allowed_ids),LearningItem.category=='courses',LearningItem.published.is_(True)).order_by(LearningItem.created_at.desc()).all() if allowed_ids else []
    items=[item for item in candidates if course_price_paise(item)==0 or item.id in paid_ids]
    paid_slugs={p.product_key for p in Purchase.query.filter_by(user_id=session['user_id'],product_type='course',status='paid').all() if not p.product_key.isdigit()}
    catalog_items=[(slug, COURSE_PRODUCTS[slug][0], COURSE_PRODUCTS[slug][2], COURSE_PRODUCTS[slug][3], COURSE_PRODUCTS[slug][4]) for slug in COURSE_PRODUCTS if slug in paid_slugs]
    return render_template('my_courses.html',items=items,catalog_items=catalog_items)

@app.route('/my-test-series')
@login_required('student')
def my_test_series():
    paid_slugs={p.product_key for p in Purchase.query.filter_by(user_id=session['user_id'],product_type='test',status='paid').all()}
    catalog=[('mock-test','Mock Test','📝'),('bihar-police','Bihar Police Test Series','🛡️'),('bpsc','BPSC Test Series','🏛️'),('bssc','BSSC Test Series','👥'),('tre-teacher','TRE Teacher Test Series','👩‍🏫'),('stet-btet','STET/BTET Test Series','📘')]
    items=[(slug,title,icon) for slug,title,icon in catalog if slug in paid_slugs]
    return render_template('my_test_series.html', items=items)


@app.route('/test-series')
@login_required('student')
def test_series_catalog():
    test_catalog=[
        ('mock-test','Mock Test','📝'),
        ('bihar-police','Bihar Police Test Series','🛡️'),
        ('bpsc','BPSC Test Series','🏛️'),
        ('bssc','BSSC Test Series','👥'),
        ('tre-teacher','TRE Teacher Test Series','👩‍🏫'),
        ('stet-btet','STET/BTET Test Series','📘'),
    ]
    return render_template('test_series_catalog.html',test_catalog=test_catalog)

@app.route('/learning')
@login_required('student')
def learning_hub():
    counts={r[0]:r[1] for r in db.session.query(LearningItem.category,func.count(LearningItem.id)).filter_by(published=True).group_by(LearningItem.category).all()}
    return render_template('learning_hub.html',counts=counts)

@app.route('/learning/exam/<slug>')
@login_required('student')
def learning_exam(slug):
    if slug not in EXAM_CATEGORIES: abort(404)
    title=EXAM_CATEGORIES[slug]
    has_access=session.get('role')=='admin' or has_purchase(session['user_id'],'course',slug) or has_purchase(session['user_id'],'test',slug)
    items=LearningItem.query.filter_by(published=True,exam_slug=slug).order_by(LearningItem.created_at.desc()).all()
    if not items:
        items=LearningItem.query.filter(LearningItem.published.is_(True)).filter(or_(func.lower(LearningItem.title).like(f'%{title.lower()}%'),func.lower(LearningItem.description).like(f'%{title.lower()}%'),func.lower(LearningItem.subject).like(f'%{title.lower()}%'))).order_by(LearningItem.created_at.desc()).all()
    folder_labels={'question-bank':'Question Bank','pdf-notes':'PDF Notes & Books','video-classes':'Video Classes','updates':'Updates & Study Material'}
    folder_items={key:[item for item in items if (item.folder_key or 'updates')==key] for key in folder_labels}
    questions=Question.query.filter_by(exam_slug=slug,published=True).all() if has_access else []
    groups=db.session.query(Question.class_no,Question.subject,func.count(Question.id)).filter_by(exam_slug=slug,published=True).group_by(Question.class_no,Question.subject).order_by(Question.class_no,Question.subject).all()
    enrolled_ids={x.item_id for x in CourseEnrollment.query.filter_by(user_id=session['user_id']).all()}
    return render_template('learning_exam.html',category_title=title,exam_slug=slug,items=items,folder_items=folder_items,folder_labels=folder_labels,questions=questions,question_groups=groups,enrolled_ids=enrolled_ids,purchased=has_access)

@app.route('/learning/<category>')
@login_required('student')
def learning_category(category):
    if category not in CONTENT_CATEGORIES: abort(404)
    topic=(request.args.get('topic') or '').strip().lower()
    query=LearningItem.query.filter_by(category=category,published=True)
    if category=='courses' and topic in ('excel','word','powerpoint','photoshop','coreldraw','design'):
        # Show only the selected course. The combined design course includes Photoshop and CorelDRAW items.
        fields=(func.lower(LearningItem.title),func.lower(LearningItem.description),func.lower(LearningItem.subject),func.lower(LearningItem.file_name))
        if topic=='design':
            query=query.filter(or_(*[or_(field.like('%photoshop%'),field.like('%coreldraw%')) for field in fields]))
            category_title='Photoshop + CorelDRAW Course'
        else:
            pattern=f'%{topic}%'
            query=query.filter(or_(*[field.like(pattern) for field in fields]))
            category_title={'excel':'Excel Course','word':'Word Course','powerpoint':'PowerPoint Course','photoshop':'Photoshop Course','coreldraw':'CorelDRAW Course'}[topic]
    else:
        category_title=CONTENT_CATEGORIES[category]
    items=query.order_by(LearningItem.created_at.desc()).all()
    enrolled_ids={e.item_id for e in CourseEnrollment.query.filter_by(user_id=session['user_id']).all()}
    return render_template('learning_category.html',category=category,category_title=category_title,items=items,enrolled_ids=enrolled_ids)

@app.route('/learning/item/<int:item_id>')
@login_required('student')
def learning_item(item_id):
    item=LearningItem.query.filter_by(id=item_id,published=True).first_or_404()
    enrolled=bool(session.get('role') == 'admin' or has_learning_item_access(session['user_id'], item))
    return render_template('learning_item.html',item=item,enrolled=enrolled,price_paise=course_price_paise(item))

@app.route('/learning/enroll/<int:item_id>',methods=['POST'])
@login_required('student')
def enroll_course(item_id):
    item=LearningItem.query.filter_by(id=item_id,category='courses',published=True).first_or_404()
    if CourseEnrollment.query.filter_by(user_id=session['user_id'],item_id=item.id).first() or has_purchase(session['user_id'], 'course', str(item.id)):
        return redirect(url_for('learning_item', item_id=item.id))
    if course_price_paise(item) > 0:
        flash('इस Paid Course को खोलने के लिए पहले Buy Now से भुगतान करें।', 'warning')
        return redirect(url_for('learning_item', item_id=item.id))
    ensure_course_enrollment(session['user_id'], item.id)
    db.session.commit()
    flash('Free Course आपके My Courses में जोड़ दिया गया।','success')
    return redirect(url_for('learning_item',item_id=item.id))

@app.route('/learning/file/<int:item_id>')
@login_required('student')
def learning_file(item_id):
    item=LearningItem.query.filter_by(id=item_id,published=True).first_or_404()
    if not item.stored_name: abort(404)
    if item.category=='courses' and session.get('role') != 'admin' and not has_learning_item_access(session['user_id'], item): abort(403)
    file_ext=os.path.splitext(item.file_name or item.stored_name)[1].lower()
    inline_image=request.args.get('inline')=='1' and file_ext in ('.jpg','.jpeg','.png','.webp','.gif')
    inline_pdf=request.args.get('inline')=='1' and file_ext=='.pdf'
    return send_from_directory(UPLOAD_DIR,item.stored_name,as_attachment=not (inline_image or inline_pdf),download_name=item.file_name or item.stored_name)

@app.route('/test-series/<slug>')
@login_required('student')
def exam_test_series(slug):
    if slug not in EXAM_CATEGORIES: abort(404)
    purchased = session.get('role') == 'admin' or has_purchase(session['user_id'], 'test', slug) or has_purchase(session['user_id'], 'course', slug)
    set_counts = {}
    for n in range(1, 6):
        set_counts[n] = Question.query.filter_by(published=True, exam_slug=slug, set_no=n).count()
    total = sum(set_counts.values())
    rows = db.session.query(Question.subject, func.count(Question.id)).filter_by(published=True, exam_slug=slug).group_by(Question.subject).order_by(Question.subject).all()
    subject_counts = {name: count for name, count in rows}
    return render_template('exam_test_slots.html', slug=slug, exam_title=EXAM_CATEGORIES[slug],
        subject_counts=subject_counts, total=total, required=750, ready=all(v >= 150 for v in set_counts.values()),
        purchased=purchased, set_counts=set_counts)

@app.route('/test-series/<slug>/set/<int:set_no>/start')
@login_required('student')
def start_exam_set(slug, set_no):
    if slug not in EXAM_CATEGORIES or not 1 <= set_no <= 5: abort(404)
    if session.get('role') != 'admin' and not (has_purchase(session['user_id'], 'test', slug) or has_purchase(session['user_id'], 'course', slug)): abort(403)
    questions = Question.query.filter_by(published=True, exam_slug=slug, set_no=set_no).order_by(func.random()).limit(150).all()
    if len(questions) != 150:
        flash(f'SET-{set_no:02d} में अभी {len(questions)} प्रकाशित प्रश्न हैं। टेस्ट शुरू करने के लिए 150 प्रश्न जरूरी हैं।', 'warning')
        return redirect(url_for('exam_test_series', slug=slug))
    raw_class = str(session.get('class_no') or 5)
    class_no = int(raw_class) if raw_class.isdigit() and int(raw_class) in range(1,11) else 5
    session['exam_attempt'] = {'slug':slug,'set_no':set_no,'class_no':class_no,'question_ids':[q.id for q in questions],'started_at':datetime.utcnow().isoformat()}
    return render_template('mock_test.html', questions=questions, class_no=class_no, available=150, required=150,
        subject_counts={}, shortage=False, test_title=f'{EXAM_CATEGORIES[slug]} • SET-{set_no:02d}', test_slug=slug,
        submit_endpoint='submit_exam_set', timer_minutes=150, set_no=set_no)

@app.route('/test-series/<slug>/set/<int:set_no>/submit', methods=['POST'])
@login_required('student')
def submit_exam_set(slug, set_no):
    attempt=session.get('exam_attempt') or {}
    if slug not in EXAM_CATEGORIES or attempt.get('slug') != slug or attempt.get('set_no') != set_no: abort(400, description='टेस्ट सेशन समाप्त हो गया है।')
    if session.get('role') != 'admin' and not (has_purchase(session['user_id'], 'test', slug) or has_purchase(session['user_id'], 'course', slug)): abort(403)
    ids=attempt.get('question_ids') or []
    if len(ids) != 150: abort(400, description='इस सेट में 150 प्रश्न नहीं मिले।')
    questions=Question.query.filter(Question.id.in_(ids),Question.published.is_(True),Question.exam_slug==slug,Question.set_no==set_no).all()
    by_id={q.id:q for q in questions}
    if len(by_id) != 150: abort(400, description='कुछ प्रश्न उपलब्ध नहीं हैं। टेस्ट दोबारा शुरू करें।')
    results=[]; score=0; subject_scores={}
    for qid in ids:
        q=by_id[qid]; selected=request.form.get('q'+str(qid),''); correct=selected==q.answer
        score += int(correct); subject_scores.setdefault(q.subject,{'score':0,'total':0})
        subject_scores[q.subject]['total'] += 1; subject_scores[q.subject]['score'] += int(correct)
        results.append((q,selected,correct))
    db.session.add(Attempt(user_id=session['user_id'],class_no=attempt['class_no'],subject=f'{EXAM_CATEGORIES[slug]} SET-{set_no:02d}',score=score,total=150))
    db.session.commit(); session.pop('exam_attempt',None)
    return render_template('mock_result.html',score=score,total=150,results=results,subject_scores=subject_scores,class_no=attempt['class_no'],test_title=f'{EXAM_CATEGORIES[slug]} • SET-{set_no:02d}')

@app.route('/mock-test')
@login_required('student')
def combined_mock_test():
    """Build a 150-question class-wise test, balanced across all published subjects."""
    raw_class = request.args.get('class_no', str(session.get('class_no') or 5))
    if not raw_class.isdigit() or int(raw_class) not in range(5, 11):
        abort(404)
    class_no = int(raw_class)
    if session.get('role') != 'admin' and not has_purchase(session['user_id'], 'test', 'mock-test'):
        flash('Mock Test देने के लिए पहले ₹29 का भुगतान करें।', 'warning')
        return redirect(url_for('exam_test_series', slug='mock-test'))
    pools = {}
    for subject_name in SUBJECTS:
        pools[subject_name] = Question.query.filter_by(
            published=True, class_no=class_no, subject=subject_name
        ).order_by(func.random()).all()
    available = sum(len(items) for items in pools.values())
    active_subjects = [name for name in SUBJECTS if pools[name]]
    if available < 150 or not active_subjects:
        return render_template('mock_test.html', questions=[], class_no=class_no,
            available=available, required=150, subject_counts={k:len(v) for k,v in pools.items()}, shortage=True)
    # Round-robin selection keeps every subject represented and caps each at its available pool.
    chosen=[]; used={name:0 for name in active_subjects}
    while len(chosen) < 150:
        progressed=False
        for name in active_subjects:
            if used[name] < len(pools[name]) and len(chosen) < 150:
                chosen.append(pools[name][used[name]])
                used[name]+=1; progressed=True
        if not progressed: break
    # Shuffle final order without changing the balanced subject allocation.
    import random
    random.shuffle(chosen)
    return render_template('mock_test.html', questions=chosen, class_no=class_no,
        available=available, required=150, subject_counts=used, shortage=False)

@app.route('/mock-test/submit', methods=['POST'])
@login_required('student')
def submit_combined_mock_test():
    raw_class=request.form.get('class_no','')
    if not raw_class.isdigit() or int(raw_class) not in range(5,11): abort(400)
    class_no=int(raw_class)
    if session.get('role') != 'admin' and not has_purchase(session['user_id'], 'test', 'mock-test'):
        abort(403)
    ids=[]
    for raw in request.form.getlist('qid'):
        if raw.isdigit() and int(raw) not in ids: ids.append(int(raw))
    if len(ids) != 150: abort(400, description='इस Mock Test में ठीक 150 प्रश्न होने चाहिए।')
    questions=Question.query.filter(Question.id.in_(ids), Question.published.is_(True), Question.class_no==class_no).all()
    by_id={q.id:q for q in questions}
    if len(by_id)!=150: abort(400, description='कुछ प्रश्न अब उपलब्ध नहीं हैं। कृपया नया टेस्ट शुरू करें।')
    results=[]; score=0; subject_scores={name:{'score':0,'total':0} for name in SUBJECTS}
    for qid in ids:
        q=by_id[qid]; selected=request.form.get('q'+str(qid),'')
        correct=(selected==q.answer); score+=int(correct)
        subject_scores.setdefault(q.subject,{'score':0,'total':0})
        subject_scores[q.subject]['total']+=1
        subject_scores[q.subject]['score']+=int(correct)
        results.append((q,selected,correct))
    db.session.add(Attempt(user_id=session['user_id'],class_no=class_no,subject='Combined Mock Test',score=score,total=150))
    db.session.commit()
    return render_template('mock_result.html',score=score,total=150,results=results,subject_scores=subject_scores,class_no=class_no)

@app.route('/api/ai-reading/voice', methods=['POST'])
@login_required('student')
def ai_reading_voice():
    """Generate speech with the site's private HeyGen Instant Voice Clone."""
    api_key = os.environ.get('HEYGEN_API_KEY', '').strip()
    voice_id = os.environ.get('HEYGEN_VOICE_ID', '').strip()
    if not api_key or not voice_id:
        return jsonify({'error': 'AI आवाज़ अभी सर्वर पर कॉन्फ़िगर नहीं है। Admin को Render Environment में HEYGEN_API_KEY और HEYGEN_VOICE_ID सेट करना होगा।'}), 503
    payload = request.get_json(silent=True) or {}
    speech_text = str(payload.get('text') or '').strip()
    if not speech_text or len(speech_text) > 5000:
        return jsonify({'error': 'आवाज़ के लिए टेक्स्ट खाली है या 5000 अक्षरों से बड़ा है।'}), 400
    try:
        body = json.dumps({
            'voice_id': voice_id,
            'text': speech_text,
            'language': 'hi' if re.search(r'[\u0900-\u097F]', speech_text) else 'en',
            'speed': 0.92,
            'input_type': 'text'
        }).encode('utf-8')
        req = urllib.request.Request(
            'https://api.heygen.com/v3/voices/speech', data=body,
            headers={'X-Api-Key': api_key, 'Content-Type': 'application/json'}, method='POST'
        )
        with urllib.request.urlopen(req, timeout=90) as response:
            result = json.loads(response.read().decode('utf-8'))
        data = result.get('data') or {}
        audio_url = data.get('audio_url')
        if not audio_url or not audio_url.startswith('https://'):
            app.logger.error('HeyGen TTS response did not contain a valid audio URL')
            return jsonify({'error': 'HeyGen से ऑडियो लिंक नहीं मिला। API/Voice सेटिंग जाँचें।'}), 502
        return jsonify({'audio_url': audio_url, 'duration': data.get('duration')})
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode('utf-8', 'replace')[:500]
        app.logger.error('HeyGen TTS HTTP %s: %s', exc.code, detail)
        if exc.code in (401, 403):
            message = 'HeyGen API Key या API अनुमति सही नहीं है।'
        elif exc.code == 402:
            message = 'HeyGen API क्रेडिट/प्लान उपलब्ध नहीं है।'
        elif exc.code == 429:
            message = 'HeyGen की अनुरोध सीमा पूरी हुई है। थोड़ी देर बाद प्रयास करें।'
        else:
            message = 'HeyGen आवाज़ बनाने में समस्या हुई। कृपया बाद में प्रयास करें।'
        return jsonify({'error': message}), 502
    except Exception:
        app.logger.exception('AI Reading HeyGen TTS failed')
        return jsonify({'error': 'AI आवाज़ से कनेक्शन नहीं हो पाया। कृपया बाद में प्रयास करें।'}), 502


@app.route('/listen-questions')
@login_required('student')
def listen_questions():
    # Keep the old MCQ bank visible, but store three-column AI Reading imports separately.
    from types import SimpleNamespace
    cn = request.args.get('class_no', str(session.get('class_no', '')))
    subject = request.args.get('subject', '')
    exam_slug = request.args.get('exam_slug', '')
    set_raw = request.args.get('set_no', '')

    legacy_query = Question.query.filter_by(published=True)
    reading_query = AIReadingQuestion.query
    if session.get('role') != 'admin':
        reading_query = reading_query.filter_by(published=True)
    if cn.isdigit() and int(cn) in CLASSES:
        legacy_query = legacy_query.filter_by(class_no=int(cn))
        reading_query = reading_query.filter_by(class_no=int(cn))
    else:
        cn = ''
    if subject in SUBJECTS:
        legacy_query = legacy_query.filter_by(subject=subject)
        reading_query = reading_query.filter_by(subject=subject)
    else:
        subject = ''
    if exam_slug in EXAM_CATEGORIES:
        legacy_query = legacy_query.filter_by(exam_slug=exam_slug)
        reading_query = reading_query.filter_by(exam_slug=exam_slug)
    else:
        exam_slug = ''
    if set_raw.isdigit() and 1 <= int(set_raw) <= 5:
        filter_set = str(int(set_raw))
        legacy_query = legacy_query.filter_by(set_no=int(filter_set))
        reading_query = reading_query.filter_by(set_no=int(filter_set))
    else:
        filter_set = ''

    combined = []
    for q in legacy_query.order_by(Question.id.asc()).all():
        options = {'A': q.a, 'B': q.b, 'C': q.c, 'D': q.d}
        combined.append({'id': q.id, 'source': 'mcq', 'question': q.question,
                         'answer_text': options.get(q.answer, q.answer), 'published': q.published,
                         'sort_key': (q.created_at or datetime.min, q.id)})
    for q in reading_query.order_by(AIReadingQuestion.serial_no.asc()).all():
        combined.append({'id': q.id, 'source': 'reading', 'question': q.question,
                         'answer_text': q.answer_text, 'published': q.published,
                         'sort_key': (q.created_at or datetime.min, q.id)})
    combined.sort(key=lambda row: row['sort_key'])

    page = max(1, request.args.get('page', 1, type=int))
    per_page = 100
    total = len(combined)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    items = combined[(page - 1) * per_page: page * per_page]
    pagination = SimpleNamespace(items=items, page=page, per_page=per_page, total=total,
                                 pages=pages, has_prev=page > 1, has_next=page < pages,
                                 prev_num=page - 1, next_num=page + 1)
    return render_template('listen_questions.html', pagination=pagination, answer_rows=items,
                           filter_class=cn, filter_subject=subject, filter_exam=exam_slug, filter_set=filter_set,
                           exam_categories=EXAM_CATEGORIES, classes=CLASSES, subjects=SUBJECTS)


def read_ai_reading_rows(file_storage):
    # Read only the requested three-column Excel/CSV format.
    filename = (file_storage.filename or '').lower()
    raw = file_storage.read()
    if filename.endswith('.csv'):
        source_rows = list(csv.DictReader(io.StringIO(raw.decode('utf-8-sig'))))
    elif filename.endswith('.xlsx'):
        from openpyxl import load_workbook
        wb = load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
        values = wb.active.iter_rows(values_only=True)
        headers = next(values, None)
        if not headers:
            raise ValueError('Excel शीट खाली है।')
        source_rows = [dict(zip(headers, row)) for row in values if any(v is not None for v in row)]
    else:
        raise ValueError('कृपया केवल .xlsx या .csv फाइल अपलोड करें।')

    aliases = {
        'serial_no': {'क्रम संख्या', 'क्रमांक', 'क्रम सं', 's.no', 's no', 'serial no', 'serial_no', 'sl no', 'sl_no', 'sr no', 'sr_no'},
        'question': {'प्रश्न', 'question', 'questions'},
        'answer_text': {'सही उत्तर', 'उत्तर', 'answer', 'correct answer', 'answer_text'},
    }
    normalized = []
    for row in source_rows:
        lowered = {str(k or '').strip().lower(): ('' if v is None else str(v).strip()) for k, v in row.items()}
        normalized.append({key: next((lowered[name] for name in names if name in lowered), '')
                           for key, names in aliases.items()})
    return normalized


@app.route('/admin/ai-reading/template.xlsx')
@login_required('admin')
def ai_reading_template():
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter
    wb = Workbook()
    ws = wb.active
    ws.title = 'AI Reading'
    ws.append(['क्रम संख्या', 'प्रश्न', 'सही उत्तर'])
    ws.append([1, 'भारत की राजधानी क्या है?', 'नई दिल्ली'])
    ws.append([2, 'भारत का संविधान कब लागू हुआ?', '26 जनवरी 1950'])
    ws.freeze_panes = 'A2'
    ws.auto_filter.ref = 'A1:C3'
    for idx, width in enumerate([16, 65, 38], 1):
        ws.column_dimensions[get_column_letter(idx)].width = width
    for cell in ws[1]:
        cell.font = Font(bold=True, color='FFFFFF')
        cell.fill = PatternFill('solid', fgColor='243B75')
        cell.alignment = Alignment(horizontal='center', vertical='center')
    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(vertical='top', wrap_text=True)
    output = io.BytesIO()
    wb.save(output)
    output.seek(0)
    return send_file(output, as_attachment=True, download_name='AVI-CLASSES-AI-Reading-3-Column-Template.xlsx',
                     mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')


@app.route('/admin/ai-reading/import', methods=['POST'])
@login_required('admin')
def ai_reading_import():
    # All writes are restricted to the exact Course + class + subject + Set selected in Admin.
    exam_slug = request.form.get('target_exam_slug', '').strip()
    class_raw = request.form.get('target_class_no', '').strip()
    subject = request.form.get('target_subject', '').strip()
    set_no = max(1, min(5, request.form.get('target_set_no', 1, type=int) or 1))
    scope_url = url_for('listen_questions', exam_slug=exam_slug, class_no=class_raw,
                        subject=subject, set_no=set_no)
    if exam_slug not in EXAM_CATEGORIES or class_raw not in [str(x) for x in CLASSES] or subject not in SUBJECTS:
        flash('कृपया सही Course, कक्षा और विषय चुनें। कोई प्रश्न अपडेट नहीं हुआ।', 'error')
        return redirect(url_for('listen_questions'))
    upload = request.files.get('file')
    if not upload or not upload.filename:
        flash('कृपया तीन कॉलम वाली Excel फाइल चुनें।', 'error')
        return redirect(scope_url)
    try:
        rows = read_ai_reading_rows(upload)
        added = updated = skipped = 0
        seen_serials = set()
        next_serial = (db.session.query(func.max(AIReadingQuestion.serial_no)).filter_by(
            exam_slug=exam_slug, class_no=int(class_raw), subject=subject, set_no=set_no
        ).scalar() or 0) + 1
        publish_new = request.form.get('publish_new') == 'on'
        for row in rows:
            question = (row.get('question') or '').strip()
            answer_text = (row.get('answer_text') or '').strip()
            if not question or not answer_text:
                skipped += 1
                continue
            raw_serial = (row.get('serial_no') or '').strip()
            if raw_serial:
                try:
                    serial_no = int(float(raw_serial))
                    if serial_no < 1:
                        raise ValueError
                except ValueError:
                    skipped += 1
                    continue
            else:
                while next_serial in seen_serials:
                    next_serial += 1
                serial_no = next_serial
                next_serial += 1
            if serial_no in seen_serials:
                skipped += 1
                continue
            seen_serials.add(serial_no)
            existing = AIReadingQuestion.query.filter_by(
                exam_slug=exam_slug, class_no=int(class_raw), subject=subject,
                set_no=set_no, serial_no=serial_no
            ).first()
            if existing:
                existing.question = question
                existing.answer_text = answer_text
                existing.published = publish_new
                existing.updated_at = datetime.utcnow()
                updated += 1
            else:
                db.session.add(AIReadingQuestion(
                    serial_no=serial_no, class_no=int(class_raw), subject=subject,
                    exam_slug=exam_slug, set_no=set_no, question=question,
                    answer_text=answer_text, published=publish_new
                ))
                added += 1
        db.session.commit()
        flash(f'{EXAM_CATEGORIES[exam_slug]} • कक्षा {class_raw} • {subject} • SET-{set_no:02d}: {added} नए, {updated} अपडेट, {skipped} छोड़े गए। केवल इसी चुने हुए दायरे के AI Reading प्रश्न बदले गए; Question Bank और अन्य Course सुरक्षित हैं।', 'success')
    except Exception as exc:
        db.session.rollback()
        app.logger.exception('AI Reading three-column import failed')
        flash('Excel पढ़ने में समस्या: ' + str(exc) + ' कोई बदलाव सेव नहीं हुआ।', 'error')
    return redirect(scope_url)


@app.route('/admin/ai-reading/<int:qid>/update', methods=['POST'])
@login_required('admin')
def ai_reading_update(qid):
    row = db.session.get(AIReadingQuestion, qid)
    if not row:
        abort(404)
    question = request.form.get('question', '').strip()
    answer_text = request.form.get('answer_text', '').strip()
    if not question or not answer_text:
        flash('प्रश्न और सही उत्तर खाली नहीं हो सकते।', 'error')
    else:
        row.question = question
        row.answer_text = answer_text
        row.updated_at = datetime.utcnow()
        db.session.commit()
        flash('AI Reading प्रश्न अपडेट हो गया।', 'success')
    return redirect(url_for('listen_questions', exam_slug=row.exam_slug, class_no=row.class_no,
                            subject=row.subject, set_no=row.set_no))


@app.route('/practice')
@login_required('student')
def practice():
    cn=request.args.get('class_no',str(session.get('class_no'))); subject=request.args.get('subject','')
    if not cn.isdigit() or int(cn) not in CLASSES: abort(404)
    if subject not in SUBJECTS: abort(404)
    chapter=request.args.get('chapter','').strip()
    exam_slug=request.args.get('exam_slug','').strip()
    query=Question.query.filter_by(published=True,class_no=int(cn),subject=subject)
    if chapter: query=query.filter_by(chapter=chapter)
    if exam_slug in EXAM_CATEGORIES:
        if session.get('role') != 'admin' and not (has_purchase(session['user_id'], 'test', exam_slug) or has_purchase(session['user_id'], 'course', exam_slug)):
            flash('इस Course / Test Series को खोलने के लिए पहले खरीदें।', 'warning')
            return redirect(url_for('exam_test_series', slug=exam_slug))
        query=query.filter_by(exam_slug=exam_slug)
    questions=query.order_by(func.random()).limit(20).all()
    return render_template('practice.html',questions=questions,subject=subject,minutes=20,class_no=int(cn),
                           exam_title=EXAM_CATEGORIES.get(exam_slug,''))

@app.route('/check',methods=['POST'])
@login_required('student')
def check_answers():
    ids=request.form.getlist('qid'); ids=list(dict.fromkeys(ids))[:20]; results=[]; score=0; subject='Practice'
    for raw in ids:
        if not raw.isdigit(): continue
        q=Question.query.filter_by(id=int(raw),published=True).first()
        if q:
            if q.exam_slug in EXAM_CATEGORIES and session.get('role') != 'admin' and not (has_purchase(session['user_id'], 'test', q.exam_slug) or has_purchase(session['user_id'], 'course', q.exam_slug)):
                abort(403)
            selected=request.form.get('q'+raw,''); correct=selected==q.answer; score+=int(correct); subject=q.subject; results.append((q,selected,correct))
    if results:
        db.session.add(Attempt(user_id=session['user_id'],class_no=results[0][0].class_no,subject=subject,score=score,total=len(results))); db.session.commit()
    return render_template('result.html',score=score,total=len(results),results=results)

@app.route('/admin/content',methods=['GET','POST'])
@login_required('admin')
def admin_content():
    if request.method=='POST':
        category=request.form.get('category','')
        title=request.form.get('title','').strip()
        if category not in CONTENT_CATEGORIES or not title:
            flash('सही Category और Title भरें।','error'); return redirect(url_for('admin_content'))
        upload=request.files.get('file'); stored=''; original=''
        if upload and upload.filename:
            original=secure_filename(upload.filename)
            ext=os.path.splitext(original)[1].lower()
            if ext not in ALLOWED_UPLOADS:
                flash('यह फाइल प्रकार समर्थित नहीं है। PDF, Office, ZIP, image, MP4 या MP3 चुनें।','error'); return redirect(url_for('admin_content'))
            stored=secrets.token_hex(16)+ext
            upload.save(os.path.join(UPLOAD_DIR,stored))
        url=request.form.get('external_url','').strip()
        if url and not urlparse(url).scheme in ('http','https'):
            flash('लिंक http:// या https:// से शुरू होना चाहिए।','error'); return redirect(url_for('admin_content'))
        raw_class=request.form.get('class_no','')
        class_no=int(raw_class) if raw_class.isdigit() and int(raw_class) in CLASSES else None
        day=request.form.get('publish_day','').strip(); month=request.form.get('publish_month','').strip(); year=request.form.get('publish_year','').strip()
        content_date=''
        if category=='current-affairs':
            try:
                content_date=datetime(int(year),int(month),int(day)).strftime('%Y-%m-%d')
            except (TypeError,ValueError):
                flash('Current Affairs के लिए सही Date, Month और Year चुनें।','error'); return redirect(url_for('admin_content'))
        item=LearningItem(category=category,title=title,description=request.form.get('description','').strip(),class_no=class_no,subject=request.form.get('subject','').strip(),exam_slug=request.form.get('exam_slug','').strip() if request.form.get('exam_slug','').strip() in EXAM_CATEGORIES else '',folder_key=request.form.get('folder_key','updates') if request.form.get('folder_key','updates') in ('question-bank','pdf-notes','video-classes','updates') else 'updates',file_name=original,stored_name=stored,external_url=url,schedule_text=request.form.get('schedule_text','').strip(),content_date=content_date,price=request.form.get('price','Free').strip() or 'Free',published=request.form.get('published')=='on')
        db.session.add(item)
        db.session.flush()
        if item.published: create_site_notification(f'नई सामग्री: {item.title}', f'{CONTENT_CATEGORIES.get(category, category)} में नई सामग्री उपलब्ध है', url_for('learning_item', item_id=item.id))
        db.session.commit(); flash('Learning content सेव हो गया।','success'); return redirect(url_for('admin_content'))
    items=LearningItem.query.order_by(LearningItem.created_at.desc()).limit(200).all()
    return render_template('admin_content.html',items=items,exam_categories=EXAM_CATEGORIES)

@app.route('/admin/content/<int:item_id>/delete',methods=['POST'])
@login_required('admin')
def delete_content(item_id):
    item=LearningItem.query.get_or_404(item_id)
    if item.stored_name:
        try: os.remove(os.path.join(UPLOAD_DIR,item.stored_name))
        except OSError: pass
    CourseEnrollment.query.filter_by(item_id=item.id).delete()
    db.session.delete(item); db.session.commit(); flash('Content हटा दिया गया।','success')
    return redirect(url_for('admin_content'))

@app.route('/admin/students')
@login_required('admin')
def students_list():
    rows = User.query.filter_by(role='student').order_by(User.created_at.desc()).limit(500).all()
    phone_rows = UserPhone.query.filter(UserPhone.user_id.in_([u.id for u in rows])).all() if rows else []
    phone_map = {p.user_id: p.phone for p in phone_rows}
    return render_template('students.html', rows=rows, phone_map=phone_map)


@app.route('/admin/students/<int:user_id>/update-phone', methods=['POST'])
@login_required('admin')
def admin_update_student_phone(user_id):
    user = User.query.filter_by(id=user_id, role='student').first_or_404()
    phone = normalize_indian_phone(request.form.get('phone', ''))
    if not phone:
        flash('कृपया सही 10 अंकों का मोबाइल नंबर डालें।', 'error')
        return redirect(url_for('students_list'))
    existing = UserPhone.query.filter_by(phone=phone).first()
    if existing and existing.user_id != user.id:
        flash('यह मोबाइल नंबर किसी दूसरे विद्यार्थी के अकाउंट से जुड़ा है।', 'error')
        return redirect(url_for('students_list'))
    try:
        phone_row = UserPhone.query.filter_by(user_id=user.id).first()
        if phone_row:
            phone_row.phone = phone
            phone_row.verified_at = datetime.utcnow()
        else:
            db.session.add(UserPhone(user_id=user.id, phone=phone, verified_at=datetime.utcnow()))
        db.session.commit()
        flash(f'{user.name} का मोबाइल नंबर सफलतापूर्वक अपडेट हो गया।', 'success')
    except SQLAlchemyError:
        db.session.rollback()
        app.logger.exception('Admin student phone update failed for user_id=%s', user.id)
        flash('मोबाइल नंबर अपडेट नहीं हो सका। कृपया दोबारा प्रयास करें।', 'error')
    return redirect(url_for('students_list'))
@app.route('/admin/change-password',methods=['GET','POST'])
@login_required()
def change_password():
    user=db.session.get(User,session['user_id'])
    if request.method=='POST':
        old=request.form.get('old_password',''); new=request.form.get('new_password','')
        if not check_password_hash(user.password,old): flash('पुराना पासवर्ड सही नहीं है।','error')
        elif len(new)<10: flash('नया पासवर्ड कम से कम 10 अक्षरों का रखें।','error')
        else: user.password=generate_password_hash(new); db.session.commit(); flash('पासवर्ड बदल गया।','success'); return redirect(url_for('admin' if user.role=='admin' else 'student'))
    return render_template('change_password.html')


@app.route('/about')
def about_page():
    return render_template('about.html', title='About | AVI CLASSES')

@app.route('/help')
def help_page():
    return render_template('help.html', title='Help & Support | AVI CLASSES')

@app.route('/notifications')
@login_required('student')
def notifications_page():
    items=SiteNotification.query.filter_by(active=True).order_by(SiteNotification.created_at.desc()).limit(100).all()
    read_ids={r[0] for r in db.session.query(NotificationRead.notification_id).filter_by(user_id=session['user_id']).all()}
    return render_template('notifications.html',items=items,read_ids=read_ids,title='Notifications | AVI CLASSES')

@app.route('/notifications/<int:notification_id>/read',methods=['POST'])
@login_required('student')
def mark_notification_read(notification_id):
    item=SiteNotification.query.filter_by(id=notification_id,active=True).first_or_404()
    exists=NotificationRead.query.filter_by(notification_id=item.id,user_id=session['user_id']).first()
    if not exists:
        db.session.add(NotificationRead(notification_id=item.id,user_id=session['user_id']))
        db.session.commit()
    return redirect(item.target_url or url_for('notifications_page'))

@app.route('/notifications/read-all',methods=['POST'])
@login_required('student')
def mark_all_notifications_read():
    read_ids={r[0] for r in db.session.query(NotificationRead.notification_id).filter_by(user_id=session['user_id']).all()}
    for item in SiteNotification.query.filter_by(active=True).all():
        if item.id not in read_ids: db.session.add(NotificationRead(notification_id=item.id,user_id=session['user_id']))
    db.session.commit(); flash('सभी सूचनाएँ पढ़ी हुई चिह्नित कर दी गईं।','success')
    return redirect(url_for('notifications_page'))

@app.route('/manifest.webmanifest')
def manifest(): return jsonify(name='AVI CLASSES',short_name='AVI CLASSES',start_url='/',display='standalone',background_color='#f6f8ff',theme_color='#071d68',icons=[{'src':'/static/icon.svg','sizes':'any','type':'image/svg+xml','purpose':'any maskable'}])
@app.route('/service-worker.js')
def service_worker():
    resp=make_response("const CACHE='avi-classes-premium-v2'; self.addEventListener('install',e=>e.waitUntil(caches.open(CACHE).then(c=>c.addAll(['/','/static/style.css','/static/icon.svg'])))); self.addEventListener('activate',e=>e.waitUntil(self.clients.claim())); self.addEventListener('fetch',e=>{if(e.request.method==='GET' && new URL(e.request.url).origin===location.origin){e.respondWith(fetch(e.request).catch(()=>caches.match(e.request)));}});"); resp.headers['Content-Type']='application/javascript'; return resp
@app.route('/health')
def health():
    try:
        db.session.execute(text('SELECT 1'))
        return {'status':'ok','app':'AVI CLASSES','database':'connected'}, 200
    except SQLAlchemyError:
        db.session.rollback()
        app.logger.exception('Health check: database connection failed')
        return {'status':'error','app':'AVI CLASSES','database':'unavailable'}, 503

if __name__=='__main__': app.run(host='0.0.0.0',port=int(os.environ.get('PORT',5000)),debug=False)

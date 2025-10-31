import os
import random
import csv
import io
import bcrypt
from datetime import datetime, timedelta
from flask import Flask, render_template, request, jsonify, make_response, session
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import func, case, and_
from flask_cors import CORS


# --- App Configuration ---
app = Flask(__name__)
CORS(app)

app.secret_key = 'your-super-secret-key-change-in-production'


basedir = os.path.abspath(os.path.dirname(__file__))

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(basedir, 'database.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
INR_CONVERSION_RATE = 83.5


# --- User model for authentication ---
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(100), unique=True, nullable=False)
    password_hash = db.Column(db.LargeBinary(60), nullable=False)


# Existing models
class Transaction(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    amount = db.Column(db.Float, nullable=False)
    transaction_type = db.Column(db.String(50), nullable=False)
    location = db.Column(db.String(100), nullable=False)
    merchant_category = db.Column(db.String(100), nullable=False)
    status = db.Column(db.String(20), nullable=False, default='Legitimate')
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<Transaction {self.id} - ${self.amount} - {self.status}>'


class Setting(db.Model):
    key = db.Column(db.String(50), primary_key=True)
    value = db.Column(db.String(100), nullable=False)


# --- Fraud Detection Logic ---
def analyze_transaction(data):
    settings = {s.key: s.value for s in Setting.query.all()}
    high_amount_threshold = float(settings.get('fraud_high_amount_threshold', '2000'))
    unusual_locations_str = settings.get('fraud_unusual_locations', 'russia,nigeria,north korea')
    unusual_locations = [loc.strip().lower() for loc in unusual_locations_str.split(',')]
    high_risk_merchant_threshold = float(settings.get('fraud_high_risk_merchant_threshold', '800'))
    atm_withdrawal_threshold = float(settings.get('fraud_atm_withdrawal_threshold', '1000'))

    is_fraudulent = False
    rules_triggered = 0
    total_rules = 4

    if data.get('amount', 0) > high_amount_threshold:
        rules_triggered += 1

    if any(loc in data.get('location', '').lower() for loc in unusual_locations):
        rules_triggered += 2

    high_risk_merchants = ['digital services', 'transfer']
    if data.get('merchant_category', '').lower() in high_risk_merchants and data.get('amount', 0) > high_risk_merchant_threshold:
        rules_triggered += 1

    if data.get('transaction_type', '').lower() == 'atm withdrawal' and data.get('amount', 0) > atm_withdrawal_threshold:
        rules_triggered += 1

    if rules_triggered >= 2:
        is_fraudulent = True

    confidence = (rules_triggered / total_rules) * 0.9 + (random.uniform(0.01, 0.09))
    if confidence > 1.0:
        confidence = 0.99

    return is_fraudulent, confidence


# --- Page Rendering Routes ---
@app.route('/')
def dashboard():
    total_txns = Transaction.query.count()
    fraud_txns = Transaction.query.filter_by(status='Fraudulent').count()
    legit_txns = total_txns - fraud_txns
    accuracy = (legit_txns / total_txns * 100) if total_txns > 0 else 100
    recent_txns = Transaction.query.order_by(Transaction.timestamp.desc()).limit(5).all()

    return render_template('index.html',
                           total=total_txns,
                           fraud=fraud_txns,
                           legit=legit_txns,
                           accuracy=f"{accuracy:.1f}%",
                           recent_transactions=recent_txns,
                           conversion_rate=INR_CONVERSION_RATE)


@app.route('/transactions')
def transactions():
    page = request.args.get('page', 1, type=int)
    pagination = Transaction.query.order_by(Transaction.id.desc()).paginate(page=page, per_page=15, error_out=False)
    return render_template('transactions.html', pagination=pagination, conversion_rate=INR_CONVERSION_RATE)


@app.route('/reports')
def reports():
    return render_template('reports.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        return render_template('login.html')

    data = request.get_json()
    email = data.get('email')
    password = data.get('password')


    if not email or not password:
        return jsonify({'error': 'Email and password required'}), 400

    user = User.query.filter_by(email=email).first()
    if not user:
        return jsonify({'error': 'Invalid credentials'}), 401

    if bcrypt.checkpw(password.encode('utf-8'), user.password_hash):
        session['email'] = email
        return jsonify({'message': 'Logged in successfully'}), 200
    else:
        return jsonify({'error': 'Invalid credentials'}), 401


@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'GET':
        return render_template('signup.html')

    email = request.form.get('email')
    password = request.form.get('password')

    if not email or not password:
        return jsonify({'error': 'Email and password required'}), 400

    existing_user = User.query.filter_by(email=email).first()
    if existing_user:
        return jsonify({'error': 'Email already exists'}), 400

    if len(password) < 8:
        return jsonify({'error': 'Password must be at least 8 characters'}), 400

    hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
    new_user = User(email=email, password_hash=hashed)
    db.session.add(new_user)
    db.session.commit()

    return jsonify({'message': 'Account created successfully'}), 201


@app.route('/transactions/analyze', methods=['POST'])
def handle_transaction_analysis():
    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid input"}), 400

    is_fraudulent, confidence = analyze_transaction(data)
    status = 'Fraudulent' if is_fraudulent else 'Legitimate'

    date_str = data.get('date')
    time_str = data.get('time')
    if date_str and time_str:
        timestamp = datetime.strptime(f"{date_str} {time_str}", "%Y-%m-%d %H:%M")
    else:
        timestamp = datetime.utcnow()

    new_transaction = Transaction(
        amount=data.get('amount'),
        transaction_type=data.get('transaction_type'),
        location=data.get('location'),
        merchant_category=data.get('merchant_category'),
        status=status,
        timestamp=timestamp
    )

    db.session.add(new_transaction)
    db.session.commit()

    return jsonify({
        "is_fraudulent": is_fraudulent,
        "fraud_confidence": confidence
    })


@app.route('/api/analytics/fraud-over-time')
def fraud_analytics_data():
    seven_days_ago = datetime.utcnow() - timedelta(days=6)
    labels = [(datetime.utcnow() - timedelta(days=i)).strftime('%a') for i in range(6, -1, -1)]
    date_labels = [(datetime.utcnow() - timedelta(days=i)).strftime('%Y-%m-%d') for i in range(6, -1, -1)]

    results = db.session.query(
        func.strftime('%Y-%m-%d', Transaction.timestamp).label('day'),
        func.sum(case((Transaction.status == 'Fraudulent', 1), else_=0)).label('fraud_count'),
        func.sum(case((Transaction.status == 'Legitimate', 1), else_=0)).label('legit_count')
    ).filter(
        Transaction.timestamp >= seven_days_ago.date()
    ).group_by('day').order_by('day').all()

    data_map = {res.day: {'fraud': res.fraud_count, 'legit': res.legit_count} for res in results}
    fraud_data = [data_map.get(day, {}).get('fraud', 0) for day in date_labels]
    legit_data = [data_map.get(day, {}).get('legit', 0) for day in date_labels]

    return jsonify({
        "labels": labels,
        "datasets": [
            {"label": "Legitimate", "data": legit_data, "backgroundColor": "#10b981"},
            {"label": "Fraudulent", "data": fraud_data, "backgroundColor": "#ef4444"}
        ]
    })


@app.route('/api/reports/generate', methods=['POST'])
def generate_report():
    filters = request.get_json()
    query = Transaction.query

    start_date_str = filters.get('startDate')
    end_date_str = filters.get('endDate')

    if start_date_str and end_date_str:
        try:
            start_date = datetime.strptime(start_date_str, '%Y-%m-%d')
            end_date = datetime.strptime(end_date_str, '%Y-%m-%d') + timedelta(days=1, seconds=-1)
            query = query.filter(Transaction.timestamp.between(start_date, end_date))
        except ValueError:
            return jsonify({"error": "Invalid date format. Use YYYY-MM-DD."}), 400

    report_type = filters.get('reportType')
    if report_type == 'fraud':
        query = query.filter_by(status='Fraudulent')
    elif report_type == 'legitimate':
        query = query.filter_by(status='Legitimate')

    transactions = query.order_by(Transaction.timestamp.desc()).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        'Transaction ID', 'Amount', 'Type', 'Location',
        'Merchant Category', 'Status', 'Timestamp (UTC)'
    ])

    for txn in transactions:
        writer.writerow([
            f"TRX-00{txn.id}",
            f"{txn.amount:.2f}",
            txn.transaction_type,
            txn.location,
            txn.merchant_category,
            txn.status,
            txn.timestamp.strftime('%Y-%m-%d %H:%M:%S')
        ])

    output.seek(0)
    response = make_response(output.getvalue())
    response.headers["Content-Disposition"] = f"attachment; filename=securecard_report_{datetime.utcnow().strftime('%Y%m%d')}.csv"
    response.headers["Content-type"] = "text/csv"
    return response


@app.route('/api/reports/data', methods=['POST'])
def generate_report_data():
    filters = request.get_json()
    query = Transaction.query

    startdatestr = filters.get("startDate")
    enddatestr = filters.get("endDate")
    if startdatestr and enddatestr:
        try:
            startdate = datetime.strptime(startdatestr, "%Y-%m-%d")
            enddate = datetime.strptime(enddatestr, "%Y-%m-%d") + timedelta(days=1, seconds=-1)
            query = query.filter(Transaction.timestamp.between(startdate, enddate))
        except ValueError:
            return jsonify({"error": "Invalid date format. Use YYYY-MM-DD."}), 400

    reporttype = filters.get("reportType")
    if reporttype == "fraud":
        query = query.filter_by(status="Fraudulent")
    elif reporttype == "legitimate":
        query = query.filter_by(status="Legitimate")

    transactions = query.order_by(Transaction.timestamp.desc()).all()
    txn_list = []
    for txn in transactions:
        txn_list.append({
            "id": f"TRX-00{txn.id}",
            "amount": f"{txn.amount:.2f}",
            "transactiontype": txn.transaction_type,
            "location": txn.location,
            "merchantcategory": txn.merchant_category,
            "status": txn.status,
            "timestamp": txn.timestamp.strftime("%Y-%m-%d %H:%M:%S")
        })
    return jsonify({"transactions": txn_list})


@app.cli.command("cleanup-transactions")
def cleanup_transactions_command():
    with app.app_context():
        print("Starting transaction cleanup job...")
        retention_setting = Setting.query.get('data_retention_days')

        if not retention_setting or not retention_setting.value.isdigit():
            print("Error: 'data_retention_days' setting is not configured or invalid. Aborting.")
            return

        days = int(retention_setting.value)
        cutoff_date = datetime.utcnow() - timedelta(days=days)

        print(f"Data retention period: {days} days. Deleting transactions older than {cutoff_date.strftime('%Y-%m-%d %H:%M:%S')} UTC.")

        transactions_to_delete = Transaction.query.filter(Transaction.timestamp < cutoff_date)
        count = transactions_to_delete.count()
        transactions_to_delete.delete(synchronize_session=False)
        db.session.commit()

        print(f"Cleanup complete. Deleted {count} old transaction(s).")


def seed_data():
    if Transaction.query.count() > 0:
        return

    print("Seeding database with initial data...")
    sample_data = [
        Transaction(amount=249.99, transaction_type='Online Purchase', location='Mumbai, India', merchant_category='Retail', status='Legitimate'),
        Transaction(amount=1250.00, transaction_type='ATM Withdrawal', location='Bangalore, India', merchant_category='Financial', status='Legitimate'),
        Transaction(amount=89.50, transaction_type='POS Terminal', location='Delhi, India', merchant_category='Retail', status='Legitimate'),
        Transaction(amount=2800.00, transaction_type='Bank Transfer', location='Kolkata, India', merchant_category='Transfer', status='Fraudulent'),
        Transaction(amount=45.75, transaction_type='Online Purchase', location='Chennai, India', merchant_category='Digital Services', status='Legitimate'),
    ]

    db.session.bulk_save_objects(sample_data)
    db.session.commit()
    print("Database seeded.")


def seed_settings():
    if Setting.query.count() > 0:
        return

    print("Seeding default settings...")
    default_settings = [
        Setting(key='real_time_monitoring', value='true'),
        Setting(key='email_alerts', value='true'),
        Setting(key='sms_notifications', value='false'),
        Setting(key='auto_block_suspicious', value='true'),
        Setting(key='two_factor_auth', value='false'),
        Setting(key='audit_logging', value='true'),
        Setting(key='data_retention_days', value='90'),
        Setting(key='api_integration', value='true'),
        Setting(key='backup_frequency', value='Weekly'),
        Setting(key='fraud_high_amount_threshold', value='2000'),
        Setting(key='fraud_unusual_locations', value='russia,nigeria,north korea'),
        Setting(key='fraud_high_risk_merchant_threshold', value='800'),
        Setting(key='fraud_atm_withdrawal_threshold', value='1000'),
    ]
    db.session.bulk_save_objects(default_settings)
    db.session.commit()
    print("Settings seeded.")


if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        seed_data()
        seed_settings()

    app.run(debug=True, port=8000)


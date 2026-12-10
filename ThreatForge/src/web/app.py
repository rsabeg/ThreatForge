from flask import Flask, render_template, redirect, url_for, request, flash
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from flask_socketio import SocketIO
from models import db, User, Alert
import sniffer_core
import threading

app = Flask(__name__)
app.config['SECRET_KEY'] = 'change-this-to-something-random'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///threatforge.db'

db.init_app(app)
socketio = SocketIO(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        if User.query.filter_by(username=username).first():
            flash('Username already taken.')
            return redirect(url_for('register'))

        user = User(username=username)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        flash('Account created. Please log in.')
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user)
            return redirect(url_for('dashboard'))

        flash('Invalid username or password.')
        return redirect(url_for('login'))

    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))


@app.route('/')
@login_required
def dashboard():
    recent_alerts = Alert.query.order_by(Alert.timestamp.desc()).limit(50).all()
    # True session total — independent of the 50-row cap above, so the
    # "Alerts logged (session)" stat and live-alerts badge can keep
    # climbing past 50 and survive a page reload correctly.
    total_alerts = Alert.query.count()
    return render_template('dashboard.html', username=current_user.username,
                            alerts=[a.to_dict() for a in recent_alerts],
                            total_alerts=total_alerts)


# ---------------------------------------------------------------------------
# New routes — wire up the sidebar tabs (ARP / SYN / RST module pages,
# Reports, Settings). Same pattern as dashboard() above: Flask-Login's
# @login_required + current_user.username, Alert.timestamp.desc(), and
# alerts handed to the template as dicts via to_dict().
# ---------------------------------------------------------------------------

@app.route('/modules/arp')
@login_required
def module_arp():
    recent_alerts = (
        Alert.query
        .filter(Alert.alert_type.like('%ARP%'))
        .order_by(Alert.timestamp.desc())
        .limit(50)
        .all()
    )
    return render_template('module_arp.html', username=current_user.username,
                            alerts=[a.to_dict() for a in recent_alerts])


@app.route('/modules/syn')
@login_required
def module_syn():
    recent_alerts = (
        Alert.query
        .filter(Alert.alert_type.like('%SYN%'))
        .order_by(Alert.timestamp.desc())
        .limit(50)
        .all()
    )
    return render_template('module_syn.html', username=current_user.username,
                            alerts=[a.to_dict() for a in recent_alerts])


@app.route('/modules/rst')
@login_required
def module_rst():
    recent_alerts = (
        Alert.query
        .filter(Alert.alert_type.like('%RST%'))
        .order_by(Alert.timestamp.desc())
        .limit(50)
        .all()
    )
    return render_template('module_rst.html', username=current_user.username,
                            alerts=[a.to_dict() for a in recent_alerts])


@app.route('/reports')
@login_required
def reports():
    # Same 50-row window dashboard() uses today. Bump the limit (or add
    # pagination) here if Reports should see further back than the
    # dashboard does — the template's client-side filter/export just works
    # over however many rows this hands it.
    recent_alerts = Alert.query.order_by(Alert.timestamp.desc()).limit(50).all()
    return render_template('reports.html', username=current_user.username,
                            alerts=[a.to_dict() for a in recent_alerts])


@app.route('/settings')
@login_required
def settings():
    return render_template('settings.html', username=current_user.username)


def run_sniffer_thread():
    with app.app_context():
        sniffer_core.init(db, Alert, socketio)
        sniffer_core.start_sniffing()


if __name__ == '__main__':
    with app.app_context():
        db.create_all()

    sniffer_thread = threading.Thread(target=run_sniffer_thread, daemon=True)
    sniffer_thread.start()

    socketio.run(app, host='0.0.0.0', port=5000, debug=False, allow_unsafe_werkzeug=True)

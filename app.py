from flask import Flask, request, jsonify, render_template, session, redirect, url_for
from flask_mysqldb import MySQL
from werkzeug.security import generate_password_hash, check_password_hash
import random, string
import json
from datetime import datetime

app = Flask(__name__)
app.secret_key = 'supersecretkey'

# ---- CONFIG ----
app.config['MYSQL_HOST'] = 'localhost'
app.config['MYSQL_USER'] = 'root'
app.config['MYSQL_PASSWORD'] = 'Annacatherin2003'
app.config['MYSQL_DB'] = 'safeconnect'
# ----------------

mysql = MySQL(app)


# ---------------- Utility Functions ----------------
def generate_password(length=8):
    chars = string.ascii_letters + string.digits
    return ''.join(random.choice(chars) for _ in range(length))


def sanitize_prefix(name: str, maxlen=6):
    s = ''.join(ch.lower() for ch in name if ch.isalnum())
    return (s[:maxlen] or 'inst')


def log_audit_event(institution_id, user_type, user_identifier, action, description, ip_address=None, user_agent=None):
    cursor = mysql.connection.cursor()
    try:
        cursor.execute("""
            INSERT INTO audit_logs 
            (institution_id, user_type, user_identifier, action, description, ip_address, user_agent)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (institution_id, user_type, user_identifier, action, description, ip_address, user_agent))
        mysql.connection.commit()
    except Exception as e:
        print(f"Audit log error: {e}")
    finally:
        cursor.close()


def get_emergency_contacts(institution_id):
    """Safely get emergency contacts, handle missing table gracefully"""
    cursor = mysql.connection.cursor()
    try:
        cursor.execute("""
            SELECT contact_type, name, phone_number, description 
            FROM emergency_contacts 
            WHERE institution_id=%s AND is_active=1 
            ORDER BY priority
        """, (institution_id,))
        return cursor.fetchall()
    except Exception as e:
        print(f"Emergency contacts table not available: {e}")
        # Return default contacts if table doesn't exist
        return [
            ('police', 'Campus Police', '911', 'Emergency police services'),
            ('hospital', 'Campus Medical', '911', 'Emergency medical services'),
            ('security', 'Security Office', '555-0100', 'Campus security'),
            ('campus_safety', 'Safety Office', '555-0101', 'General safety concerns')
        ]
    finally:
        cursor.close()


# ------------------ Public Pages -------------------
@app.route('/')
def index():
    return render_template('index.html')


@app.route('/about')
def about():
    return render_template('about.html')


@app.route('/features')
def features():
    return render_template('features.html')


@app.route('/contact')
def contact():
    return render_template('contact.html')


# --------------- Institution Registration --------------
@app.route('/institution/register')
def institution_register_page():
    return render_template('institution-register.html')


@app.route('/register/institution', methods=['POST'])
def register_institution():
    data = request.form
    institution_name = data.get('institutionName', '').strip()
    institution_type = data.get('institutionType', '').strip()
    address = data.get('address', '').strip()
    city = data.get('city', '').strip()
    zip_code = data.get('zipCode', '').strip()
    admin_name = data.get('adminName', '').strip()
    admin_email = data.get('adminEmail', '').strip().lower()
    admin_phone = data.get('adminPhone', '').strip()
    password = data.get('password', '')
    confirm_password = data.get('confirmPassword', '')
    student_count_str = data.get('studentCount', '0')

    if not institution_name or not admin_email or not password:
        return jsonify({'error': 'Missing required fields'}), 400

    if password != confirm_password:
        return jsonify({'error': 'Passwords do not match'}), 400

    try:
        student_count = int(student_count_str)
    except ValueError:
        student_count = 0

    cursor = mysql.connection.cursor()
    try:
        # Check if already registered
        cursor.execute("SELECT id FROM institutions WHERE admin_email = %s", (admin_email,))
        if cursor.fetchone():
            return jsonify({'error': 'Admin email already registered'}), 400

        # Insert institution
        cursor.execute("""
            INSERT INTO institutions
            (name, institution_type, address, city, zip_code, admin_name, admin_email, admin_phone, admin_password_hash, student_count)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
        """, (institution_name, institution_type, address, city, zip_code, admin_name, admin_email, admin_phone,
              generate_password_hash(password), student_count))
        mysql.connection.commit()

        institution_id = cursor.lastrowid

        # Generate shared student login
        short = sanitize_prefix(institution_name)
        student_username = f"student_{short}{institution_id}"
        student_plain_password = generate_password(8)
        student_password_hash = generate_password_hash(student_plain_password)

        cursor.execute("""
            UPDATE institutions
            SET student_username = %s, student_password_hash = %s
            WHERE id = %s
        """, (student_username, student_password_hash, institution_id))
        mysql.connection.commit()

        # Try to create default emergency contacts
        try:
            default_contacts = [
                ('police', 'Campus Police', '911', 'Emergency police services', 1),
                ('hospital', 'Campus Medical', '911', 'Emergency medical services', 2),
                ('security', 'Security Office', '555-0100', 'Campus security', 3),
                ('campus_safety', 'Safety Office', '555-0101', 'General safety concerns', 4)
            ]

            for contact_type, name, phone, description, priority in default_contacts:
                cursor.execute("""
                    INSERT INTO emergency_contacts 
                    (institution_id, contact_type, name, phone_number, description, priority)
                    VALUES (%s, %s, %s, %s, %s, %s)
                """, (institution_id, contact_type, name, phone, description, priority))

            mysql.connection.commit()
        except Exception as e:
            print(f"Could not create emergency contacts: {e}")
            mysql.connection.rollback()

        # Log the registration
        log_audit_event(
            institution_id,
            'admin',
            admin_email,
            'institution_registration',
            f'Institution {institution_name} registered successfully'
        )

        return jsonify({
            'message': 'Institution registered successfully',
            'adminUsername': admin_email,
            'studentUsername': student_username,
            'studentPassword': student_plain_password
        })
    except Exception as e:
        mysql.connection.rollback()
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()


# ------------------ Student Login --------------------
@app.route('/student/login', methods=['POST'])
def student_login():
    username = request.form.get('username')
    password = request.form.get('password')

    cursor = mysql.connection.cursor()
    cursor.execute("""
        SELECT student_password_hash, id, name 
        FROM institutions 
        WHERE student_username=%s
    """, (username,))
    user = cursor.fetchone()
    cursor.close()

    if user and check_password_hash(user[0], password):
        session['student_username'] = username
        session['institution_id'] = user[1]
        session['institution_name'] = user[2]

        # Log login
        log_audit_event(
            user[1],
            'student',
            username,
            'student_login',
            'Student logged in successfully',
            request.remote_addr,
            request.headers.get('User-Agent')
        )

        return redirect(url_for('student_dashboard'))
    else:
        return render_template('index.html', error='Invalid username or password')


@app.route('/student/logout')
def student_logout():
    if 'institution_id' in session and 'student_username' in session:
        log_audit_event(
            session['institution_id'],
            'student',
            session['student_username'],
            'student_logout',
            'Student logged out'
        )

    session.pop('student_username', None)
    session.pop('institution_id', None)
    session.pop('institution_name', None)
    return redirect(url_for('index'))


# ------------------ Student Dashboard ----------------
@app.route('/student/dashboard')
def student_dashboard():
    if 'student_username' not in session:
        return redirect(url_for('index'))

    username = session['student_username']
    institution_id = session.get('institution_id')

    cursor = mysql.connection.cursor()
    # Get institution info
    cursor.execute("""
        SELECT id, name, address, admin_phone
        FROM institutions
        WHERE student_username=%s
    """, (username,))
    inst = cursor.fetchone()

    if not inst:
        cursor.close()
        return render_template('student-dashboard.html', error="Institution data not found")

    institution_id, inst_name, inst_address, inst_phone = inst

    # Complaint counts
    cursor.execute("SELECT COUNT(*) FROM complaints WHERE student_username=%s", (username,))
    total_complaints = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM complaints WHERE student_username=%s AND status='resolved'", (username,))
    resolved_complaints = cursor.fetchone()[0]

    # Get emergency contacts for this institution (with safe handling)
    emergency_contacts = get_emergency_contacts(institution_id)

    cursor.close()

    return render_template('student-dashboard.html',
                           student_username=username,
                           institution_id=institution_id,
                           institution_name=inst_name,
                           institution_address=inst_address,
                           institution_contact=inst_phone,
                           total_complaints=total_complaints,
                           resolved_complaints=resolved_complaints,
                           emergency_contacts=emergency_contacts
                           )


# ------------------ Submit Complaint ----------------
@app.route('/submit_complaint', methods=['POST'])
def submit_complaint():
    if 'student_username' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    student_username = session['student_username']
    student_name = request.form.get('studentName')
    student_email = request.form.get('studentEmail', '')
    subject = request.form.get('complaintTitle')
    description = request.form.get('complaintDescription')

    # Location data
    latitude = request.form.get('latitude')
    longitude = request.form.get('longitude')
    location_address = request.form.get('locationAddress')

    cursor = mysql.connection.cursor()
    try:
        # Get the institution ID
        cursor.execute("SELECT id FROM institutions WHERE student_username=%s", (student_username,))
        inst = cursor.fetchone()
        if not inst:
            return jsonify({'error': 'Institution not found'}), 400

        institution_id = inst[0]

        # Insert complaint with location data
        cursor.execute("""
            INSERT INTO complaints 
            (institution_id, student_username, student_name, student_email, subject, description, latitude, longitude, location_address)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, (institution_id, student_username, student_name, student_email, subject, description, latitude, longitude,
              location_address))
        mysql.connection.commit()

        complaint_id = cursor.lastrowid

        # Log the complaint submission
        log_audit_event(
            institution_id,
            'student',
            student_username,
            'complaint_submitted',
            f'Complaint #{complaint_id} submitted: {subject}',
            request.remote_addr
        )

        return jsonify({'success': True, 'complaint_id': complaint_id})
    except Exception as e:
        mysql.connection.rollback()
        return jsonify({'success': False, 'error': str(e)})
    finally:
        cursor.close()


# ------------------ Emergency Alert -----------------
@app.route('/emergency_alert', methods=['POST'])
def emergency_alert():
    if 'student_username' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    student_username = session['student_username']
    data = request.get_json()

    latitude = data.get('latitude')
    longitude = data.get('longitude')
    location_address = data.get('location_address')
    student_name = data.get('student_name', 'Unknown Student')

    cursor = mysql.connection.cursor()
    try:
        # Get the institution ID
        cursor.execute("SELECT id FROM institutions WHERE student_username=%s", (student_username,))
        inst = cursor.fetchone()
        if not inst:
            return jsonify({'error': 'Institution not found'}), 400

        institution_id = inst[0]

        # Insert emergency alert using the correct schema
        cursor.execute("""
            INSERT INTO emergency_alerts 
            (institution_id, message, sent_by, alert_type)
            VALUES (%s, %s, %s, %s)
        """, (institution_id,
              f'Emergency alert from {student_name} at {location_address or "unknown location"} (Coordinates: {latitude}, {longitude})',
              student_username,
              'emergency'))
        mysql.connection.commit()

        alert_id = cursor.lastrowid

        # Also create a high-priority complaint automatically
        cursor.execute("""
            INSERT INTO complaints 
            (institution_id, student_username, student_name, subject, description, latitude, longitude, location_address, priority, status)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, (institution_id, student_username, student_name,
              'EMERGENCY ALERT - Immediate Assistance Required',
              f'Emergency alert activated by {student_name} at {location_address or "unknown location"}. Coordinates: {latitude}, {longitude}. Immediate response required.',
              latitude, longitude, location_address, 'high', 'open'))
        mysql.connection.commit()

        # Log emergency alert
        log_audit_event(
            institution_id,
            'student',
            student_username,
            'emergency_alert_activated',
            f'Emergency alert #{alert_id} activated by {student_name}',
            request.remote_addr
        )

        return jsonify({
            'success': True,
            'alert_id': alert_id,
            'message': 'Emergency alert sent successfully. Help is on the way.'
        })
    except Exception as e:
        mysql.connection.rollback()
        return jsonify({'success': False, 'error': str(e)})
    finally:
        cursor.close()


# ------------------ Get Safety Zones -----------------
@app.route('/api/safety_zones')
def get_safety_zones():
    if 'institution_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    institution_id = session['institution_id']
    cursor = mysql.connection.cursor()

    try:
        cursor.execute("""
            SELECT name, zone_type, latitude, longitude, address, contact_number, description
            FROM safety_zones
            WHERE institution_id = %s AND is_active = 1
        """, (institution_id,))

        safety_zones = []
        for zone in cursor.fetchall():
            safety_zones.append({
                'name': zone[0],
                'type': zone[1],
                'latitude': float(zone[2]) if zone[2] else None,
                'longitude': float(zone[3]) if zone[3] else None,  # Fixed syntax error here
                'address': zone[4],
                'contact': zone[5],
                'description': zone[6]
            })

        cursor.close()
        return jsonify({'safety_zones': safety_zones})
    except Exception as e:
        cursor.close()
        return jsonify({'safety_zones': []})  # Return empty array if table doesn't exist


# ------------------ Complaint Status -----------------
@app.route('/complaint_status', methods=['GET'])
def complaint_status():
    complaint_id = request.args.get('complaintId', '').strip()
    complaint = None

    if complaint_id:
        cursor = mysql.connection.cursor()
        cursor.execute("""
            SELECT id, student_name, student_username, student_email, subject, description, status, created_at, latitude, longitude, location_address
            FROM complaints
            WHERE id = %s
        """, (complaint_id,))
        result = cursor.fetchone()
        cursor.close()

        if result:
            complaint = {
                'id': result[0],
                'student_name': result[1],
                'student_username': result[2],
                'student_email': result[3],
                'subject': result[4],
                'description': result[5],
                'status': result[6],
                'created_at': result[7],
                'latitude': result[8],
                'longitude': result[9],
                'location_address': result[10]
            }

    return render_template('student-dashboard.html', complaint=complaint)


# ------------------ Admin Login --------------------
@app.route('/admin/login', methods=['POST'])
def admin_login():
    email = request.form.get('email')
    password = request.form.get('password')

    cursor = mysql.connection.cursor()
    cursor.execute("SELECT admin_password_hash, id, name FROM institutions WHERE admin_email=%s", (email,))
    admin = cursor.fetchone()
    cursor.close()

    if admin and check_password_hash(admin[0], password):
        session['admin_id'] = admin[1]
        session['admin_name'] = admin[2]

        # Log admin login
        log_audit_event(
            admin[1],
            'admin',
            email,
            'admin_login',
            'Admin logged in successfully',
            request.remote_addr,
            request.headers.get('User-Agent')
        )

        return redirect(url_for('admin_dashboard'))
    else:
        return render_template('index.html', admin_error="Invalid admin credentials")


@app.route('/admin/logout')
def admin_logout():
    if 'admin_id' in session:
        log_audit_event(
            session['admin_id'],
            'admin',
            session.get('admin_name', 'Unknown'),
            'admin_logout',
            'Admin logged out'
        )

    session.pop('admin_id', None)
    session.pop('admin_name', None)
    return redirect(url_for('index'))


# ------------------ Admin Dashboard -----------------
@app.route('/admin/dashboard')
def admin_dashboard():
    if 'admin_id' not in session:
        return redirect(url_for('index'))

    admin_id = session['admin_id']
    cursor = mysql.connection.cursor()

    # Get institution name
    cursor.execute("SELECT name FROM institutions WHERE id = %s", (admin_id,))
    inst = cursor.fetchone()

    # Get all complaints for this institution with proper field mapping
    cursor.execute("""
        SELECT 
            id, 
            student_name, 
            student_username, 
            subject, 
            description, 
            status, 
            created_at, 
            latitude, 
            longitude, 
            location_address, 
            priority
        FROM complaints
        WHERE institution_id = %s
        ORDER BY 
            CASE 
                WHEN priority = 'high' THEN 1
                WHEN priority = 'medium' THEN 2
                ELSE 3
            END,
            created_at DESC
    """, (admin_id,))

    complaints_data = cursor.fetchall()

    # Convert to list of dictionaries for easier template access
    complaints = []
    for comp in complaints_data:
        complaints.append({
            'id': comp[0],
            'student_name': comp[1],
            'student_username': comp[2],
            'subject': comp[3],
            'description': comp[4],
            'status': comp[5],
            'created_at': comp[6],
            'latitude': comp[7],
            'longitude': comp[8],
            'location_address': comp[9],
            'priority': comp[10]
        })

    # Get emergency alerts
    cursor.execute("""
        SELECT id, message, sent_by, created_at
        FROM emergency_alerts
        WHERE institution_id = %s AND created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
        ORDER BY created_at DESC
    """, (admin_id,))
    emergency_alerts = cursor.fetchall()

    # Get stats
    cursor.execute("SELECT COUNT(*) FROM complaints WHERE institution_id = %s", (admin_id,))
    total_complaints = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM complaints WHERE institution_id = %s AND status = 'resolved'", (admin_id,))
    resolved_complaints = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM emergency_alerts WHERE institution_id = %s AND created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)",
        (admin_id,))
    recent_alerts = cursor.fetchone()[0]

    cursor.close()

    return render_template('admin-dashboard.html',
                           institution_name=inst[0],
                           complaints=complaints,  # Now using dictionary format
                           emergency_alerts=emergency_alerts,
                           total_complaints=total_complaints,
                           resolved_complaints=resolved_complaints,
                           recent_alerts=recent_alerts)


# ------------------ Update Complaint Status -----------------
@app.route('/update_status/<int:complaint_id>/<string:new_status>', methods=['POST'])
def update_status(complaint_id, new_status):
    if 'admin_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 403

    if new_status not in ['resolved', 'in_progress', 'open']:
        return jsonify({'error': 'Invalid status'}), 400

    cursor = mysql.connection.cursor()
    try:
        cursor.execute("UPDATE complaints SET status = %s WHERE id = %s", (new_status, complaint_id))
        mysql.connection.commit()

        # Log status update
        log_audit_event(
            session['admin_id'],
            'admin',
            session.get('admin_name', 'Unknown'),
            'complaint_status_updated',
            f'Complaint #{complaint_id} status updated to {new_status}'
        )

        return jsonify({'success': True})
    except Exception as e:
        mysql.connection.rollback()
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()


# ------------------ Get Emergency Alerts -----------------
@app.route('/api/emergency_alerts')
def get_emergency_alerts():
    if 'admin_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 403

    admin_id = session['admin_id']
    cursor = mysql.connection.cursor()

    cursor.execute("""
        SELECT id, message, sent_by, created_at
        FROM emergency_alerts
        WHERE institution_id = %s AND created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
        ORDER BY created_at DESC
    """, (admin_id,))

    alerts = []
    for alert in cursor.fetchall():
        alerts.append({
            'id': alert[0],
            'message': alert[1],
            'sent_by': alert[2],
            'created_at': alert[3].strftime('%Y-%m-%d %H:%M:%S') if alert[3] else None
        })

    cursor.close()
    return jsonify({'alerts': alerts})


# ---------------- Run App ----------------------------
if __name__ == '__main__':
    app.run(debug=True)
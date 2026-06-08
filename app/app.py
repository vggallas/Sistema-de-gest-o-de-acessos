import os
import json
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, jsonify, flash
from flask_mysqldb import MySQL
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'dev-secret-key-change-in-production')

app.config['MYSQL_HOST'] = os.environ.get('MYSQL_HOST', 'localhost')
app.config['MYSQL_USER'] = os.environ.get('MYSQL_USER', 'root')
app.config['MYSQL_PASSWORD'] = os.environ.get('MYSQL_PASSWORD', '')
app.config['MYSQL_DB'] = os.environ.get('MYSQL_DB', 'access_matrix')
app.config['MYSQL_CURSORCLASS'] = 'DictCursor'

mysql = MySQL(app)

def get_db():
    return mysql.connection.cursor()

def log_action(user_id, user_name, action, module=None, resource_id=None, description=None, status='success'):
    try:
        cur = get_db()
        ip = request.remote_addr
        cur.execute("""
            INSERT INTO audit_logs (user_id, user_name, action, module, resource_id, description, ip_address, status)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """, (user_id, user_name, action, module, resource_id, description, ip, status))
        mysql.connection.commit()
    except Exception as e:
        print(f"Log error: {e}")

def get_user_permissions(user_id):
    cur = get_db()
    cur.execute("""
        SELECT m.slug, p.can_read, p.can_create, p.can_update, p.can_delete
        FROM permissions p
        JOIN modules m ON p.module_id = m.id
        JOIN users u ON u.profile_id = p.profile_id
        WHERE u.id = %s
    """, (user_id,))
    rows = cur.fetchall()
    return {r['slug']: r for r in rows}

def check_permission(module_slug, action='can_read'):
    if 'user_id' not in session:
        return False
    perms = session.get('permissions', {})
    module_perms = perms.get(module_slug, {})
    return bool(module_perms.get(action, False))

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def permission_required(module_slug, action='can_read'):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if 'user_id' not in session:
                return redirect(url_for('login'))
            if not check_permission(module_slug, action):
                log_action(
                    session['user_id'], session['user_name'],
                    'ACCESS_DENIED', module_slug,
                    description=f"Tentativa de acesso negado: {action} em {module_slug}",
                    status='denied'
                )
                return render_template('denied.html', module=module_slug, action=action), 403
            return f(*args, **kwargs)
        return decorated
    return decorator

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        cur = get_db()
        cur.execute("""
            SELECT u.*, p.name as profile_name
            FROM users u JOIN profiles p ON u.profile_id = p.id
            WHERE u.email = %s AND u.is_active = TRUE
        """, (email,))
        user = cur.fetchone()
        if user and check_password_hash(user['password_hash'], password):
            perms = get_user_permissions(user['id'])
            session_perms = {}
            for slug, p in perms.items():
                session_perms[slug] = {
                    'can_read': bool(p['can_read']),
                    'can_create': bool(p['can_create']),
                    'can_update': bool(p['can_update']),
                    'can_delete': bool(p['can_delete']),
                }
            session['user_id'] = user['id']
            session['user_name'] = user['name']
            session['user_email'] = user['email']
            session['profile'] = user['profile_name']
            session['profile_id'] = user['profile_id']
            session['permissions'] = session_perms
            session['avatar'] = user['avatar_initials'] or user['name'][:2].upper()

            cur.execute("UPDATE users SET last_login = NOW() WHERE id = %s", (user['id'],))
            mysql.connection.commit()
            log_action(user['id'], user['name'], 'LOGIN', description='Login realizado com sucesso')
            return redirect(url_for('dashboard'))
        else:
            log_action(None, email, 'LOGIN_FAILED', description='Tentativa de login inválida', status='error')
            return render_template('login.html', error='E-mail ou senha inválidos.')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    log_action(session['user_id'], session['user_name'], 'LOGOUT', description='Logout realizado')
    session.clear()
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    cur = get_db()
    cur.execute("SELECT COUNT(*) as c FROM users WHERE is_active = TRUE")
    total_users = cur.fetchone()['c']
    cur.execute("SELECT COUNT(*) as c FROM profiles")
    total_profiles = cur.fetchone()['c']
    cur.execute("SELECT COUNT(*) as c FROM modules")
    total_modules = cur.fetchone()['c']
    cur.execute("SELECT COUNT(*) as c FROM audit_logs WHERE DATE(created_at) = CURDATE()")
    today_actions = cur.fetchone()['c']
    cur.execute("""
        SELECT action, module, description, status, created_at, user_name
        FROM audit_logs ORDER BY created_at DESC LIMIT 8
    """)
    recent_logs = cur.fetchall()
    return render_template('dashboard.html',
        total_users=total_users,
        total_profiles=total_profiles,
        total_modules=total_modules,
        today_actions=today_actions,
        recent_logs=recent_logs
    )

@app.route('/users')
@login_required
@permission_required('users', 'can_read')
def users_list():
    cur = get_db()
    cur.execute("""
        SELECT u.id, u.name, u.email, u.is_active, u.last_login, u.created_at,
               p.name as profile_name, p.id as profile_id
        FROM users u JOIN profiles p ON u.profile_id = p.id
        ORDER BY u.created_at DESC
    """)
    users = cur.fetchall()
    cur.execute("SELECT id, name FROM profiles ORDER BY name")
    profiles = cur.fetchall()
    log_action(session['user_id'], session['user_name'], 'VIEW', 'users', description='Listagem de usuários')
    return render_template('users.html', users=users, profiles=profiles)

@app.route('/users/create', methods=['POST'])
@login_required
@permission_required('users', 'can_create')
def users_create():
    name = request.form.get('name', '').strip()
    email = request.form.get('email', '').strip()
    password = request.form.get('password', '')
    profile_id = request.form.get('profile_id')
    if not all([name, email, password, profile_id]):
        return jsonify({'success': False, 'message': 'Todos os campos são obrigatórios'}), 400
    try:
        cur = get_db()
        cur.execute("SELECT id FROM users WHERE email = %s", (email,))
        if cur.fetchone():
            return jsonify({'success': False, 'message': 'E-mail já cadastrado'}), 400
        pw_hash = generate_password_hash(password)
        initials = ''.join([w[0] for w in name.split()][:2]).upper()
        cur.execute("""
            INSERT INTO users (name, email, password_hash, profile_id, avatar_initials)
            VALUES (%s, %s, %s, %s, %s)
        """, (name, email, pw_hash, profile_id, initials))
        mysql.connection.commit()
        new_id = cur.lastrowid
        log_action(session['user_id'], session['user_name'], 'CREATE', 'users', new_id, f'Usuário criado: {name}')
        return jsonify({'success': True, 'message': 'Usuário criado com sucesso'})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/users/<int:uid>/toggle', methods=['POST'])
@login_required
@permission_required('users', 'can_update')
def users_toggle(uid):
    if uid == session['user_id']:
        return jsonify({'success': False, 'message': 'Não é possível desativar seu próprio usuário'}), 400
    cur = get_db()
    cur.execute("SELECT is_active, name FROM users WHERE id = %s", (uid,))
    user = cur.fetchone()
    if not user:
        return jsonify({'success': False, 'message': 'Usuário não encontrado'}), 404
    new_status = not user['is_active']
    cur.execute("UPDATE users SET is_active = %s WHERE id = %s", (new_status, uid))
    mysql.connection.commit()
    action = 'ACTIVATE' if new_status else 'DEACTIVATE'
    log_action(session['user_id'], session['user_name'], action, 'users', uid, f'Usuário {user["name"]} {"ativado" if new_status else "desativado"}')
    return jsonify({'success': True, 'active': new_status})

@app.route('/users/<int:uid>/delete', methods=['POST'])
@login_required
@permission_required('users', 'can_delete')
def users_delete(uid):
    if uid == session['user_id']:
        return jsonify({'success': False, 'message': 'Não é possível excluir seu próprio usuário'}), 400
    cur = get_db()
    cur.execute("SELECT name FROM users WHERE id = %s", (uid,))
    user = cur.fetchone()
    if not user:
        return jsonify({'success': False, 'message': 'Usuário não encontrado'}), 404
    cur.execute("DELETE FROM users WHERE id = %s", (uid,))
    mysql.connection.commit()
    log_action(session['user_id'], session['user_name'], 'DELETE', 'users', uid, f'Usuário excluído: {user["name"]}')
    return jsonify({'success': True})

@app.route('/profiles')
@login_required
@permission_required('profiles', 'can_read')
def profiles_list():
    cur = get_db()
    cur.execute("""
        SELECT p.id, p.name, p.description, p.created_at,
               COUNT(u.id) as user_count
        FROM profiles p LEFT JOIN users u ON u.profile_id = p.id
        GROUP BY p.id ORDER BY p.id
    """)
    profiles = cur.fetchall()
    log_action(session['user_id'], session['user_name'], 'VIEW', 'profiles', description='Listagem de perfis')
    return render_template('profiles.html', profiles=profiles)

@app.route('/profiles/create', methods=['POST'])
@login_required
@permission_required('profiles', 'can_create')
def profiles_create():
    name = request.form.get('name', '').strip()
    description = request.form.get('description', '').strip()
    if not name:
        return jsonify({'success': False, 'message': 'Nome é obrigatório'}), 400
    try:
        cur = get_db()
        cur.execute("INSERT INTO profiles (name, description) VALUES (%s, %s)", (name, description))
        mysql.connection.commit()
        new_id = cur.lastrowid
        cur.execute("SELECT id FROM modules")
        modules = cur.fetchall()
        for m in modules:
            cur.execute("""
                INSERT IGNORE INTO permissions (profile_id, module_id) VALUES (%s, %s)
            """, (new_id, m['id']))
        mysql.connection.commit()
        log_action(session['user_id'], session['user_name'], 'CREATE', 'profiles', new_id, f'Perfil criado: {name}')
        return jsonify({'success': True, 'message': 'Perfil criado com sucesso'})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/permissions')
@login_required
@permission_required('permissions', 'can_read')
def permissions_matrix():
    cur = get_db()
    cur.execute("SELECT * FROM profiles ORDER BY id")
    profiles = cur.fetchall()
    cur.execute("SELECT * FROM modules ORDER BY id")
    modules = cur.fetchall()
    cur.execute("SELECT * FROM permissions")
    perms_raw = cur.fetchall()
    matrix = {}
    for p in profiles:
        matrix[p['id']] = {}
        for m in modules:
            matrix[p['id']][m['id']] = {'can_read': False, 'can_create': False, 'can_update': False, 'can_delete': False}
    for perm in perms_raw:
        pid, mid = perm['profile_id'], perm['module_id']
        if pid in matrix and mid in matrix[pid]:
            matrix[pid][mid] = {
                'can_read': bool(perm['can_read']),
                'can_create': bool(perm['can_create']),
                'can_update': bool(perm['can_update']),
                'can_delete': bool(perm['can_delete']),
            }
    log_action(session['user_id'], session['user_name'], 'VIEW', 'permissions', description='Visualização da matriz')
    return render_template('permissions.html', profiles=profiles, modules=modules, matrix=matrix)

@app.route('/permissions/update', methods=['POST'])
@login_required
@permission_required('permissions', 'can_update')
def permissions_update():
    data = request.get_json()
    profile_id = data.get('profile_id')
    module_id = data.get('module_id')
    action = data.get('action')
    value = data.get('value', False)
    valid_actions = ['can_read', 'can_create', 'can_update', 'can_delete']
    if action not in valid_actions:
        return jsonify({'success': False, 'message': 'Ação inválida'}), 400
    try:
        cur = get_db()
        cur.execute(f"""
            INSERT INTO permissions (profile_id, module_id, {action})
            VALUES (%s, %s, %s)
            ON DUPLICATE KEY UPDATE {action} = %s
        """, (profile_id, module_id, value, value))
        mysql.connection.commit()
        log_action(session['user_id'], session['user_name'], 'UPDATE', 'permissions',
                   description=f'Permissão atualizada: perfil={profile_id} módulo={module_id} {action}={value}')
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/audit')
@login_required
@permission_required('audit', 'can_read')
def audit_logs():
    cur = get_db()
    cur.execute("""
        SELECT al.*, u.name as user_display
        FROM audit_logs al
        LEFT JOIN users u ON al.user_id = u.id
        ORDER BY al.created_at DESC LIMIT 200
    """)
    logs = cur.fetchall()
    cur.execute("SELECT DISTINCT action FROM audit_logs ORDER BY action")
    actions = cur.fetchall()
    cur.execute("SELECT DISTINCT module FROM audit_logs WHERE module IS NOT NULL ORDER BY module")
    modules = cur.fetchall()
    log_action(session['user_id'], session['user_name'], 'VIEW', 'audit', description='Acesso ao módulo de auditoria')
    return render_template('audit.html', logs=logs, actions=actions, modules=modules)

@app.route('/audit/data')
@login_required
@permission_required('audit', 'can_read')
def audit_data():
    action_filter = request.args.get('action', '')
    module_filter = request.args.get('module', '')
    status_filter = request.args.get('status', '')
    query = "SELECT * FROM audit_logs WHERE 1=1"
    params = []
    if action_filter:
        query += " AND action = %s"; params.append(action_filter)
    if module_filter:
        query += " AND module = %s"; params.append(module_filter)
    if status_filter:
        query += " AND status = %s"; params.append(status_filter)
    query += " ORDER BY created_at DESC LIMIT 200"
    cur = get_db()
    cur.execute(query, params)
    logs = cur.fetchall()
    for log in logs:
        if log.get('created_at'):
            log['created_at'] = log['created_at'].strftime('%d/%m/%Y %H:%M:%S')
    return jsonify(logs)

@app.route('/erp/<module_slug>')
@login_required
def erp_module(module_slug):
    valid_slugs = ['financial', 'inventory', 'sales', 'reports']
    if module_slug not in valid_slugs:
        return redirect(url_for('dashboard'))
    action_map = {'can_read': 'read', 'can_create': 'create', 'can_update': 'update', 'can_delete': 'delete'}
    has_read = check_permission(module_slug, 'can_read')
    if not has_read:
        log_action(session['user_id'], session['user_name'], 'ACCESS_DENIED', module_slug,
                   description=f'Acesso negado ao módulo ERP: {module_slug}', status='denied')
        return render_template('denied.html', module=module_slug, action='read'), 403
    log_action(session['user_id'], session['user_name'], 'VIEW', module_slug, description=f'Acesso ao módulo ERP: {module_slug}')
    perms = session.get('permissions', {}).get(module_slug, {})
    module_names = {
        'financial': 'Financeiro',
        'inventory': 'Estoque',
        'sales': 'Vendas',
        'reports': 'Relatórios'
    }
    return render_template(f'erp/{module_slug}.html',
        module_name=module_names.get(module_slug, module_slug),
        module_slug=module_slug,
        perms=perms
    )

@app.route('/erp/<module_slug>/action', methods=['POST'])
@login_required
def erp_action(module_slug):
    data = request.get_json() or {}
    action = data.get('action', 'create')
    perm_map = {'create': 'can_create', 'update': 'can_update', 'delete': 'can_delete', 'read': 'can_read'}
    perm_key = perm_map.get(action, 'can_read')
    if not check_permission(module_slug, perm_key):
        log_action(session['user_id'], session['user_name'], 'ACCESS_DENIED', module_slug,
                   description=f'Ação negada: {action} em {module_slug}', status='denied')
        return jsonify({'success': False, 'message': f'Você não tem permissão para executar esta ação ({action})'}), 403
    log_action(session['user_id'], session['user_name'], action.upper(), module_slug,
               description=f'Ação ERP executada: {action} em {module_slug}')
    return jsonify({'success': True, 'message': f'Ação "{action}" executada com sucesso no módulo {module_slug}'})

@app.route('/api/check-permission')
@login_required
def api_check_permission():
    module = request.args.get('module', '')
    action = request.args.get('action', 'can_read')
    result = check_permission(module, action)
    return jsonify({'allowed': result, 'module': module, 'action': action})

@app.route('/api/session-info')
@login_required
def api_session_info():
    return jsonify({
        'user_id': session['user_id'],
        'user_name': session['user_name'],
        'profile': session['profile'],
        'permissions': session.get('permissions', {})
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)

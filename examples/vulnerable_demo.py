"""
Test file with intentional security vulnerabilities for ACRA demonstration.
DO NOT USE THIS CODE IN PRODUCTION!
"""

import sqlite3
import os
import subprocess


def get_user_vulnerable(uid):
    """SQL Injection vulnerability - user input directly concatenated."""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    # VULNERABLE: Direct string concatenation
    query = 'SELECT * FROM users WHERE id = ' + uid
    cursor.execute(query)
    return cursor.fetchone()


def get_user_safe(uid):
    """Safe version using parameterized queries."""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    # SAFE: Parameterized query
    cursor.execute('SELECT * FROM users WHERE id = ?', (uid,))
    return cursor.fetchone()


def login_user(username, password):
    """Hardcoded secret vulnerability."""
    # VULNERABLE: Hardcoded API key
    api_key = 'sk-12345abcdef67890'
    
    # Also vulnerable: password in log
    print(f'User {username} logging in with password: {password}')
    
    return {'status': 'success', 'api_key': api_key}


def process_file(filename):
    """Path traversal vulnerability."""
    # VULNERABLE: No path validation
    with open('/data/' + filename, 'r') as f:
        return f.read()


def execute_command(user_input):
    """Command injection vulnerability."""
    # VULNERABLE: User input passed directly to shell
    os.system(f'ping {user_input}')


def safe_command(user_input):
    """Safe command execution."""
    # SAFE: Using subprocess with proper escaping
    subprocess.run(['ping', user_input], check=True)


class UserService:
    """Example class with IDOR vulnerability."""
    
    def get_user_data(self, user_id, requesting_user_id):
        """Insecure Direct Object Reference - missing access control."""
        # VULNERABLE: No permission check
        conn = sqlite3.connect('users.db')
        cursor = conn.cursor()
        query = f"SELECT * FROM users WHERE id = {user_id}"
        cursor.execute(query)
        return cursor.fetchone()
    
    def get_user_data_safe(self, user_id, requesting_user_id):
        """Safe version with access control."""
        # SAFE: Check permissions first
        if requesting_user_id != user_id:
            raise PermissionError("Access denied")
        
        conn = sqlite3.connect('users.db')
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
        return cursor.fetchone()


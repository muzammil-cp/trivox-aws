"""Create/reset an admin without source-code passwords. Run with panel stopped."""
import argparse
import getpass
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ['TRIVOX_BACKGROUND'] = '0'
from app import init_db, get_db
from werkzeug.security import generate_password_hash

parser = argparse.ArgumentParser()
parser.add_argument('username')
args = parser.parse_args()
if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_. -]{0,63}', args.username):
    parser.error('Use 1–64 letters, numbers, spaces, underscores, dots or hyphens')
password = getpass.getpass('New password (at least 12 characters): ')
if len(password) < 12 or password != getpass.getpass('Confirm password: '):
    raise SystemExit('Passwords must match and contain at least 12 characters')
init_db()
with get_db() as db:
    db.execute('INSERT INTO users(username,password,is_admin) VALUES(?,?,1) '
               'ON CONFLICT(username) DO UPDATE SET password=excluded.password,is_admin=1,is_suspended=0',
               (args.username, generate_password_hash(password)))
print('Administrator saved. No password was written to source code.')

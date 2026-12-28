import os, sys, time
os.environ['EAEASY_DB'] = '/opt/eaeasy/data/eaeasy.db'
sys.path.insert(0, '/opt/eaeasy/server')
import db

print('db path ->', getattr(db, 'DB', getattr(db, 'DB_PATH', '?')))
db.set_admin_password('boss', 'Cmyhj13140089@')
print('check_admin ->', db.check_admin('boss', 'Cmyhj13140089@'))

c = db.conn()
c.execute("INSERT INTO events(ts,kind,message,ip) VALUES(?,?,?,?)",
          (int(time.time()), 'changepw', '管理员 boss 密码由管理员重置', '127.0.0.1'))
c.commit()
c.close()
print('ok')

import sqlite3, time
c = sqlite3.connect('/opt/eaeasy/data/eaeasy.db')
r = c.execute('SELECT account,machine,ip,last_seen FROM bindings').fetchone()
print('account=%s machine=%s ip=%s' % (r[0], r[1], r[2]))
print('last_seen:', time.strftime('%m-%d %H:%M:%S', time.localtime(r[3])))
print('now      :', time.strftime('%m-%d %H:%M:%S'))
print('ago      : %d s' % (time.time() - r[3]))
print('== recent events ==')
for row in c.execute('SELECT ts,kind,message,ip FROM events ORDER BY id DESC LIMIT 6'):
    print(time.strftime('%m-%d %H:%M:%S', time.localtime(row[0])), row[1], row[2], row[3])

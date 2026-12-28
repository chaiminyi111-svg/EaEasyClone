import sqlite3, time
c = sqlite3.connect('/opt/eaeasy/data/eaeasy.db')
c.row_factory = sqlite3.Row
print('== licenses ==')
for r in c.execute('SELECT id,key,plan,days,status,expires_at FROM licenses'):
    d = dict(r)
    d['expires_human'] = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(d['expires_at'])) if d['expires_at'] else None
    print(d)
print('== bindings ==')
for r in c.execute('SELECT license_id,account,machine,last_seen FROM bindings'):
    d = dict(r); d['last_seen_human'] = time.strftime('%m-%d %H:%M:%S', time.localtime(d['last_seen'])); print(d)
print('now:', time.strftime('%m-%d %H:%M:%S'))
print('== events ==')
for r in c.execute('SELECT ts,kind,license_id,message,ip FROM events ORDER BY id DESC LIMIT 12'):
    print(time.strftime('%m-%d %H:%M:%S', time.localtime(r['ts'])), r['kind'], r['license_id'], r['message'], r['ip'])

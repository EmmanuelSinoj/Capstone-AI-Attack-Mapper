import sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
for (t,) in c.execute("select name from sqlite_master where type='table' order by 1"):
    print(t, c.execute(f'select count(*) from "{t}"').fetchone()[0])

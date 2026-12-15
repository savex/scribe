import re,sys,collections
lines=open(sys.argv[1]).read().split('\n')
start=next(i for i,l in enumerate(lines) if l.startswith('Call graph:'))
end=next(i for i,l in enumerate(lines) if 'Total number in stack' in l or l.startswith('Sort by top of stack'))
node=re.compile(r'^(\s*[+!:| ]*)(\d+) (.*)$')
stack=[]  # (depth,count,name,childsum)
selfs=[]
def pop_to(d):
    while stack and stack[-1][0]>=d:
        dep,cnt,name,cs,path=stack.pop()
        selfs.append((cnt-cs,path))
for l in lines[start+1:end]:
    m=node.match(l)
    if not m: continue
    depth=len(m.group(1)); cnt=int(m.group(2)); name=m.group(3)
    pop_to(depth)
    if stack: stack[-1][3]+=cnt
    path=(stack[-1][4] if stack else [])+[name]
    stack.append([depth,cnt,name,0,path])
pop_to(-1)
WAIT=('__psynch_cvwait','semaphore_wait_trap','__semwait_signal','kevent','__workq_kernreturn','mach_msg')
cats=[('generator','scribe_tests4load8generate'),('poller','scribe_tests4load3run'),
('sqlite events/state','sqlite3'),('storage_sqlite','storage_sqlite'),('storage_manager','storage_manager'),
('enrich','scribe_enrich'),('module encdns','module_encdns'),('module url','module_url'),('policy','scribe_policy'),
('pipeline','pipeline'),('chain','5chain'),('serde_json','serde_json'),('tokio','tokio')]
tot=collections.Counter()
for c,path in selfs:
    if c<=0: continue
    leaf=path[-1]
    if any(w in leaf for w in WAIT): continue
    cat='other'
    joined=' '.join(path)
    for name,pat in cats:
        if pat in joined: cat=name; break
    tot[cat]+=c
s=sum(tot.values())
for k,v in tot.most_common(): print(f"{k:22} {v:5}  {100*v/s:5.1f}%")
print('total',s)
print('--- sqlite by caller')
sub=collections.Counter()
for c,path in selfs:
    if c<=0 or any(w in path[-1] for w in WAIT): continue
    j=' '.join(path)
    if 'scribe_tests4load' in j: continue
    if 'sqlite3' not in j and 'storage_sqlite' not in j: continue
    fr=[p for p in path if 'storage_sqlite' in p or 'storage_manager' in p]
    key=fr[-1][:150] if fr else '?'
    key=re.sub(r'Cs[0-9A-Za-z]+_','',key)
    sub[key]+=c
for k,v in sub.most_common(12): print(v,k)

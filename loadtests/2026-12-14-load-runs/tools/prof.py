import re,sys,collections
WAIT=('__psynch_cvwait','semaphore_wait_trap','__semwait_signal','kevent','__workq_kernreturn','mach_msg2_trap','__psynch_mutexwait')
lines=open(sys.argv[1]).read().split('\n')
start=next(i for i,l in enumerate(lines) if l.startswith('Call graph:'))
end=next(i for i,l in enumerate(lines) if l.startswith('Total number in stack'))
pat=re.compile(r'^(\s*[+!:| ]*)(\d+) (.*)$')
nodes=[]
for l in lines[start+1:end]:
    m=pat.match(l)
    if not m: continue
    nodes.append([len(m.group(1)),int(m.group(2)),m.group(3)])
def name(f):
    f=re.sub(r'\s+\(in [^)]*\).*','',f)
    # demangle-ish: pick crate::...::fn parts from v0 mangled
    return f
# build tree
stack=[];busy_self=[0]*len(nodes);parent=[-1]*len(nodes);thread=[None]*len(nodes)
for i,(d,c,f) in enumerate(nodes):
    while stack and nodes[stack[-1]][0]>=d: stack.pop()
    parent[i]=stack[-1] if stack else -1
    thread[i]=f if parent[i]==-1 else thread[parent[i]]
    stack.append(i)
childsum=[0]*len(nodes)
for i in range(len(nodes)):
    if parent[i]>=0: childsum[parent[i]]+=nodes[i][1]
for i,(d,c,f) in enumerate(nodes):
    s=c-childsum[i]
    busy_self[i]=0 if any(w in f for w in WAIT) else s
incl=collections.Counter();per_thread=collections.Counter()
for i in range(len(nodes)):
    b=busy_self[i]
    if not b: continue
    per_thread[thread[i][:60]]+=b
    seen=set();j=i
    while j>=0:
        n=name(nodes[j][2])
        if n not in seen: incl[n]+=b;seen.add(n)
        j=parent[j]
tot=sum(per_thread.values())
print('busy samples',tot)
for t,c in per_thread.most_common(): print(f'{c:6} {t}')
print('---')
filt=sys.argv[2] if len(sys.argv)>2 else 'scribe'
for n,c in incl.most_common(400):
    if filt in n: print(f'{c:6} {n[:200]}')

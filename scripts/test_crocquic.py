#!/usr/bin/env python3
"""Real CLI integration tests. Python standard library only; no root required.
The restricted-host setting CROC_QUIC_BIND_IP uses loopback explicitly. These tests
do not claim to reproduce two physical Internet NATs or raw packet capture.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
import platform
import sys
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time
import uuid
from udp_only import selftest as guard_selftest, restrict_child

def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()

def port():
    while True:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.bind(('127.0.0.1',0));p=s.getsockname()[1]
        if p<65000:return p

class Lab:
    def __init__(self,binary,work,trace):
        self.binary=str(binary.resolve());self.work=work;self.trace=trace and shutil.which('strace');self.guard=guard_selftest()
        if self.trace:
            probe=subprocess.run([self.trace,'-o',str(work/'strace-probe.txt'),'true'],capture_output=True)
            if probe.returncode:self.trace=None
        self.results=[];self.processes=[];self.files=[];self.secrets=[];self.socket_samples=0;self.udp_samples=0;self.tcp_sockets=set();self.proc_error=None
        self.env=dict(os.environ)
        for k in list(self.env):
            if k.upper().endswith('_PROXY') or k.upper().startswith('CROC_'):self.env.pop(k)
        self.env.update(CROC_NO_UPDATE_CHECK='1',CROC_CONFIG_DIR=str(work/'config'),CROC_QUIC_BIND_IP='127.0.0.1',CROC_QUIC_STUN='')
        if os.name=='nt':self.env.update(APPDATA=str(work/'config'),LOCALAPPDATA=str(work/'local-config'))
        self.p=port();self.relay=None;self.start_relay()
    def spawn(self,args,log,cwd=None,secret=None,trace=False):
        env=dict(self.env)
        if secret:env['CROC_SECRET']=secret
        cmd=[self.binary]+args
        if trace and self.trace:cmd=[self.trace,'-f','-e','trace=socket,connect','-o',str(log)+'.sockets']+cmd
        f=log.open('w');self.files.append(f)
        p=subprocess.Popen(cmd,env=env,cwd=cwd,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,preexec_fn=restrict_child if self.guard.get("status")=="PASS" else None)
        self.processes.append(p);return p
    def start_relay(self):
        log=self.work/('relay-'+str(len(self.processes))+'.log')
        self.relay=self.spawn(['relay','--host','127.0.0.1','--port',str(self.p),'--transfers','9','--source-join-limit','10000','--room-join-limit','10000'],log,trace=self.trace)
        end=time.monotonic()+8
        while time.monotonic()<end:
            if self.relay.poll() is not None:raise RuntimeError('relay exited: '+log.read_text())
            if 'relay listening on UDP' in log.read_text():time.sleep(.15);return
            time.sleep(.05)
        raise RuntimeError('relay startup timeout')
    def stop(self,p):
        if p.poll() is None:
            p.terminate()
            try:p.wait(timeout=5)
            except subprocess.TimeoutExpired:p.kill();p.wait()
    def common(self):
        return ['--debug','--yes','--overwrite','--ignore-stdin','--disable-clipboard','--relay','127.0.0.1:'+str(self.p)]
    def setup(self,name):
        d=self.work/name;(d/'send').mkdir(parents=True);(d/'recv').mkdir();return d
    def secret(self):
        s='1234-quic-test-'+uuid.uuid4().hex;self.secrets.append(s);return s
    def sample_sockets(self):
        if sys.platform!='linux':self.proc_error='Linux /proc is unavailable on this platform';return
        for proc in self.processes:
            if proc.poll() is not None:continue
            try:
                fds=Path('/proc')/str(proc.pid)/'fd';inodes=set()
                for fd in fds.iterdir():
                    try:target=os.readlink(fd)
                    except FileNotFoundError:continue
                    if target.startswith('socket:['):inodes.add(target[8:-1])
                for kind in ['tcp','tcp6','udp','udp6']:
                    for line in (Path('/proc')/str(proc.pid)/'net'/kind).read_text().splitlines()[1:]:
                        cols=line.split()
                        if len(cols)>9 and cols[9] in inodes:
                            if kind.startswith('tcp'):self.tcp_sockets.add(str(proc.pid)+':'+kind+':'+cols[1])
                            else:self.udp_samples+=1
                self.socket_samples+=1
            except FileNotFoundError:pass
            except OSError as e:self.proc_error=str(e)
    def wait_pair(self,s,r,timeout=45):
        deadline=time.monotonic()+timeout
        while s.poll() is None or r.poll() is None:
            self.sample_sockets()
            if time.monotonic()>deadline:self.stop(s);self.stop(r);raise AssertionError('transfer timeout')
            for name,p in [('sender',s),('receiver',r)]:
                if p.poll() not in [None,0]:self.stop(s);self.stop(r);raise AssertionError(name+' exited '+str(p.returncode))
            time.sleep(.02)
        assert s.returncode==0 and r.returncode==0,'nonzero transfer exit'
    def live_socket_audit(self):
        assert not self.tcp_sockets,'TCP sockets observed: '+str(self.tcp_sockets)
        if self.proc_error or not self.udp_samples:return {'status':'NOT_RUN','reason':self.proc_error or 'no UDP samples available'}
        return {'samples':self.socket_samples,'udp_observations':self.udp_samples,'tcp_observations':0,'method':'PID-owned /proc fd socket inodes matched to tcp/tcp6/udp/udp6 tables, polled every 20 ms; not syscall tracing'}
    def verify(self,d):
        hashes={}
        for f in (d/'send').rglob('*'):
            rel=f.relative_to(d/'send');target=d/'recv'/rel
            if f.is_dir():assert target.is_dir(),str(rel)+' directory missing';continue
            assert target.exists(),str(rel)+' missing'
            expected=sha(f);actual=sha(target);assert expected==actual,str(rel)+' checksum mismatch';hashes[str(rel)]=actual
        return hashes
    def transfer(self,name,route='relay',streams=4,tree=False,local=False,extra=None,expected=None):
        d=self.setup(name)
        if tree:
            (d/'send'/'tai-lieu'/'empty-folder').mkdir(parents=True)
            (d/'send'/'tai-lieu'/'tieng-Viet-đẹp.txt').write_text('Xin chào QUIC\n'*200,encoding='utf-8')
            (d/'send'/'tai-lieu'/'empty.bin').touch()
            for i in range(30):(d/'send'/'tai-lieu'/('tiny-%02d.txt'%i)).write_bytes(os.urandom(100+i))
            (d/'send'/'extra.bin').write_bytes(os.urandom(1024*1024));names=['tai-lieu','extra.bin']
        else:(d/'send'/'payload.bin').write_bytes(os.urandom(4*1024*1024));names=['payload.bin']
        common=self.common();secret=self.secret()
        if local:
            lp=port();common+=['--local'];send_opts=['--port',str(lp)];recv_extra=['--ip','127.0.0.1:'+str(lp)]
        else:send_opts=['--no-local'];recv_extra=[]
        # Policy and parallelism retain croc's original sender option names.
        s=self.spawn(common+['send','--transport',route,'--transfers',str(streams)]+send_opts+names,d/'sender.log',d/'send',secret,True)
        time.sleep(.25)
        r=self.spawn(common+recv_extra,d/'receiver.log',d/'recv',secret,True)
        self.wait_pair(s,r);hashes=self.verify(d)
        log=(d/'sender.log').read_text()
        expect=expected or ('direct' if route in ['direct','auto'] else 'relay')
        assert 'QUIC committed data route='+expect in log,'wrong committed route'
        if 'derpmap' in log or 'fetching DERPMap' in log:raise AssertionError('legacy DERP used in QUIC mode')
        return {'route':expect,'streams':streams,'sha256':hashes,'local':local}
    def simple_generated_code(self,external=False,delay=0):
        name='generated-code-'+('relay' if external else 'two-process')+('-delayed' if delay else '')
        d=self.setup(name);(d/'send'/'payload.bin').write_bytes(os.urandom(256*1024))
        common=['--debug','--disable-clipboard']
        if external:common+=['--relay','127.0.0.1:'+str(self.p)]
        opts=['send']+(['--no-local','--transport','relay'] if external else [])
        s=self.spawn(common+opts+['payload.bin'],d/'sender.log',d/'send')
        code=None;deadline=time.monotonic()+8
        while time.monotonic()<deadline:
            text=(d/'sender.log').read_text();m=re.search(r'\n  crocquic (?:--relay \S+ )?([a-z0-9-]+)\n',text)
            if m:code=m.group(1);self.secrets.append(code);break
            if s.poll() is not None:raise AssertionError('sender exited before code')
            time.sleep(.02)
        assert code,'no generated receive command'
        until=time.monotonic()+delay
        while time.monotonic()<until:self.sample_sockets();time.sleep(.05)
        r=self.spawn(common+['--yes','--out',str(d/'recv'),code],d/'receiver.log',d)
        self.wait_pair(s,r)
        assert not list(d.rglob('*.crt')) and not list(d.rglob('*.key')),'manual key files created'
        combined=(d/'sender.log').read_text()+(d/'receiver.log').read_text()
        assert 'started TCP' not in combined
        if delay:assert 'expired or mismatched relay capability' not in combined
        return {'sha256':self.verify(d),'manual_certificates':False,'generated_code':True,'delay_seconds':delay}
    def remembered_relay(self):
        d=self.setup('remembered-relay');(d/'send'/'payload.bin').write_bytes(os.urandom(1024*1024));secret=self.secret()
        common=self.common()+['--remember']
        s=self.spawn(common+['send','--no-local','--transport','relay','payload.bin'],d/'sender.log',d/'send',secret);time.sleep(.2)
        args=['--yes','--debug','--out',str(d/'recv'),secret]
        r=self.spawn(args,d/'receiver.log',d)
        self.wait_pair(s,r)
        settings=(Path(self.env['CROC_CONFIG_DIR'])/'settings.json').read_text()
        assert secret not in settings and 'PRIVATE KEY' not in settings
        (Path(self.env['CROC_CONFIG_DIR'])/'settings.json').unlink()
        return {'sha256':self.verify(d),'receiver_relay_option_required':False}
    def old_options(self,kind):
        d=self.setup('old-options-'+kind);common=self.common();secret=self.secret()
        opts=['send','--no-local','--transport','relay','--code',secret]
        if kind=='text':opts+=['--text','Xin chao crocquic old options'];names=[]
        elif kind=='skip-existing':
            (d/'send'/'payload.bin').write_bytes(os.urandom(4000));(d/'recv'/'payload.bin').write_bytes((d/'send'/'payload.bin').read_bytes());names=['payload.bin']
        elif kind=='zip':
            (d/'send'/'folder').mkdir();(d/'send'/'folder'/'notes.txt').write_text('ZIP roundtrip');opts+=['--zip'];names=['folder']
        elif kind=='exclude':
            (d/'send'/'folder').mkdir();(d/'send'/'folder'/'keep.txt').write_text('Keep me');(d/'send'/'folder'/'drop.tmp').write_text('Exclude me');opts+=['--exclude','.tmp'];names=['folder']
        s=self.spawn(common+opts+names,d/'sender.log',d/'send');time.sleep(.2)
        extra=['--stdout'] if kind in ['text','skip-existing'] else []
        r=self.spawn(common+extra,d/'receiver.log',d/'recv',secret)
        self.wait_pair(s,r)
        if kind=='text':assert 'Xin chao crocquic old options' in (d/'receiver.log').read_text();return {'stdout_contains_sent_text':True}
        if kind=='exclude':assert (d/'recv'/'folder'/'keep.txt').exists() and not (d/'recv'/'folder'/'drop.tmp').exists();return {'excluded_file_absent':True}
        return {'sha256':self.verify(d)}
    def resume(self):
        d=self.setup('resume-after-kill');(d/'send'/'payload.bin').write_bytes(os.urandom(8*1024*1024));secret=self.secret();common=self.common()+['--no-compress'];send=common+['--throttleUpload','1m','send','--transport','relay','--no-local','payload.bin']
        s=self.spawn(send,d/'sender-first.log',d/'send',secret);time.sleep(.2);r=self.spawn(common,d/'receiver-first.log',d/'recv',secret)
        deadline=time.monotonic()+15
        while time.monotonic()<deadline:
            if 'first-decrypted-data-byte' in (d/'receiver-first.log').read_text():break
            if s.poll() is not None:raise AssertionError('sender exited before interruption')
            time.sleep(.05)
        else:raise AssertionError('no received chunk before interruption')
        time.sleep(1.2);r.kill();r.wait();self.stop(s)
        s=self.spawn(send,d/'sender-second.log',d/'send',secret);time.sleep(.2);r=self.spawn(common,d/'receiver-second.log',d/'recv',secret);self.wait_pair(s,r,45)
        text=(d/'receiver-second.log').read_text();m=re.search(r'QUIC resume existing_bytes=(\d+) remaining_bytes=(\d+)',text);assert m and int(m.group(1))>0,'resume did not reuse existing bytes'
        return {'existing_bytes':int(m.group(1)),'remaining_bytes':int(m.group(2)),'sha256':self.verify(d)}
    def restart_relay(self):
        d=self.setup('reconnect-after-relay-restart');(d/'send'/'payload.bin').write_bytes(os.urandom(8*1024*1024));secret=self.secret();common=self.common()+['--no-compress']
        s=self.spawn(common+['--throttleUpload','1m','send','--transport','relay','--no-local','payload.bin'],d/'sender.log',d/'send',secret);time.sleep(.2);r=self.spawn(common,d/'receiver.log',d/'recv',secret)
        deadline=time.monotonic()+15
        while 'first-decrypted-data-byte' not in (d/'receiver.log').read_text():
            if time.monotonic()>deadline:raise AssertionError('no received chunk')
            time.sleep(.05)
        time.sleep(.7);self.stop(self.relay);self.start_relay();self.wait_pair(s,r,60)
        assert 'reconnect attempt' in (d/'sender.log').read_text()+(d/'receiver.log').read_text(),'no reconnect occurred'
        return {'sha256':self.verify(d)}
    def wrong_code(self):
        d=self.setup('reject-wrong-code');(d/'send'/'secret.bin').write_bytes(os.urandom(4096));s=self.spawn(self.common()+['send','--transport','relay','--no-local','secret.bin'],d/'sender.log',d/'send',self.secret());time.sleep(.2);r=self.spawn(self.common(),d/'receiver.log',d/'recv',self.secret())
        try:rc=r.wait(timeout=15);assert rc!=0,'wrong code accepted'
        finally:self.stop(s);self.stop(r)
        assert not list((d/'recv').iterdir());return {'receiver_exit':rc}
    def unreachable_udp(self):
        d=self.setup('unreachable-udp');args=self.common();args[args.index('--relay')+1]='127.0.0.1:'+str(port());p=self.spawn(args,d/'receiver.log',d/'recv',self.secret(),True);code=p.wait(timeout=12);assert code!=0;return {'exit_code':code,'note':'unused UDP endpoint, not a firewall-wide UDP-deny experiment'}
    def audit_sockets(self):
        files=list(self.work.rglob('*.sockets'))
        if not files:return {'status':'NOT_RUN','reason':'strace unavailable or disabled'}
        tcp=[]
        for f in files:
            for line in f.read_text().splitlines():
                if 'socket(AF_INET' in line and 'SOCK_STREAM' in line:tcp.append(str(f)+': '+line)
        assert not tcp,'TCP socket seen: '+'\n'.join(tcp[:5]);return {'status':'PASS','trace_files':len(files),'inet_stream_sockets':0}
    def audit_quic(self):
        files=list((self.work/'qlog').glob('*'))
        assert files,'no QUIC traces were emitted'
        protocols={};versions=set();packets=Counter()
        for path in files:
            records=[]
            for line in path.read_text(errors='replace').replace('\x1e','\n').splitlines():
                if line.strip():
                    try:records.append(json.loads(line))
                    except json.JSONDecodeError:continue
            if not records:continue
            assert records[0].get('qlog_version'),'invalid qlog header'
            chosen=None;handshake=False;stream_frames=0;stream_bytes=0
            for event in records[1:]:
                data=event.get('data',{});name=event.get('name','')
                if name=='transport:alpn_information':chosen=data.get('chosen_alpn',{}).get('string_value')
                if name=='transport:version_information' and data.get('chosen_version'):versions.add(data['chosen_version'])
                if name=='quic:connection_state_updated' and data.get('new') in ['handshake_complete','handshake_confirmed']:handshake=True
                if name in ['transport:packet_sent','transport:packet_received']:
                    packets[data.get('header',{}).get('packet_type','unknown')]+=1
                    if name=='transport:packet_sent':
                        for frame in data.get('frames',[]):
                            if frame.get('frame_type')=='stream':stream_frames+=1;stream_bytes+=frame.get('length',0)
            if chosen:
                summary=protocols.setdefault(chosen,{'connections':0,'completed_handshakes':0,'stream_frames_sent':0,'stream_bytes_sent':0})
                summary['connections']+=1;summary['completed_handshakes']+=int(handshake);summary['stream_frames_sent']+=stream_frames;summary['stream_bytes_sent']+=stream_bytes
        for alpn in ['crocquic-file/2','croc-file-direct/1']:
            result=protocols.get(alpn,{})
            assert result.get('completed_handshakes',0)>0,'no completed QUIC handshake: '+alpn
            assert result.get('stream_bytes_sent',0)>0,'no QUIC application stream bytes: '+alpn
        assert packets['initial']>0 and packets['handshake']>0,'missing QUIC handshake packet types'
        return {'qlog_files':len(files),'negotiated_versions':sorted(versions),'packet_types':dict(packets),'protocols':protocols}
    def case(self,name,fn):
        start=time.monotonic()
        try:details=fn();r={'name':name,'status':'PASS','seconds':round(time.monotonic()-start,3),'details':details}
        except Exception as e:r={'name':name,'status':'FAIL','seconds':round(time.monotonic()-start,3),'error':str(e)}
        if r.get('details',{}).get('status')=='NOT_RUN':r['status']='NOT_RUN'
        self.results.append(r);print(json.dumps({k:v for k,v in r.items() if k!='details'},ensure_ascii=False),flush=True)
    def finish(self):
        for p in self.processes:self.stop(p)
        for f in self.files:f.close()
        for p in self.work.rglob('*.log'):
            s=p.read_text(errors='replace')
            for secret in self.secrets:s=s.replace(secret,'<TEST-CODE-REDACTED>')
            p.write_text(s)
        report={'results':self.results,'kernel_udp_only_guard':self.guard,'limitations':['Loopback/explicit-IP integration tests, not two physical Internet NATs.','Socket traces are syscall evidence, not raw NIC packet capture.','Windows binary must be tested on Windows separately.']}
        (self.work/'results.json').write_text(json.dumps(report,indent=2,ensure_ascii=False))
        return all(r['status'] in ['PASS','NOT_RUN'] for r in self.results)

def main():
    target_os={'Windows':'windows','Darwin':'darwin','Linux':'linux'}.get(platform.system(),'linux')
    target_arch='arm64' if platform.machine().lower() in ['aarch64','arm64'] else 'amd64'
    default_binary=Path('bin')/(target_os+'-'+target_arch)/('crocquic.exe' if os.name=='nt' else 'crocquic')
    parser=argparse.ArgumentParser();parser.add_argument('--binary',type=Path,default=default_binary);parser.add_argument('--work',type=Path);parser.add_argument('--trace',action='store_true');parser.add_argument('--quick',action='store_true');parser.add_argument('--qlog',action='store_true');args=parser.parse_args()
    work=args.work.resolve() if args.work else Path(tempfile.mkdtemp(prefix='crocquic-test-'));work.mkdir(parents=True,exist_ok=True)
    if args.qlog:
        qdir=work/'qlog';qdir.mkdir(exist_ok=True);os.environ['QLOGDIR']=str(qdir)
    lab=Lab(args.binary,work,args.trace)
    try:
        lab.case('udp-only-kernel-filter',lambda:lab.guard)
        lab.case('generated-code-two-process',lambda:lab.simple_generated_code())
        lab.case('generated-code-explicit-relay',lambda:lab.simple_generated_code(external=True))
        lab.case('remembered-relay',lab.remembered_relay)
        for option_case in ['text','skip-existing','zip','exclude']:
            lab.case('old-options-'+option_case,lambda k=option_case:lab.old_options(k))
        lab.case('relay-1-stream',lambda:lab.transfer('relay-1-stream',streams=1))
        lab.case('direct-4-streams',lambda:lab.transfer('direct-4-streams','direct'))
        lab.case('auto-prefers-direct',lambda:lab.transfer('auto-prefers-direct','auto'))
        old_bind=lab.env['CROC_QUIC_BIND_IP'];lab.env['CROC_QUIC_BIND_IP']='192.0.2.123'
        lab.case('auto-fallback-relay',lambda:lab.transfer('auto-fallback-relay','auto',expected='relay'))
        lab.env['CROC_QUIC_BIND_IP']=old_bind
        lab.case('directory-unicode-multiple-files',lambda:lab.transfer('directory-unicode-multiple-files',tree=True))
        lab.case('local-offline-explicit-ip',lambda:lab.transfer('local-offline-explicit-ip',local=True))
        if not args.quick:
            lab.case('relay-8-streams',lambda:lab.transfer('relay-8-streams',streams=8))
            lab.case('direct-8-streams',lambda:lab.transfer('direct-8-streams','direct',8))
            lab.case('sender-waits-35-seconds',lambda:lab.simple_generated_code(external=True,delay=35))
            lab.case('resume-after-kill',lab.resume)
            lab.case('reconnect-after-relay-restart',lab.restart_relay)
        lab.case('reject-wrong-code',lab.wrong_code);lab.case('unreachable-udp',lab.unreachable_udp)
        if args.qlog:
            lab.stop(lab.relay)
            lab.case('quic-handshakes-and-streams',lab.audit_quic)
        lab.case('live-no-tcp-sockets',lab.live_socket_audit)
        if args.trace:lab.case('syscall-no-tcp-file-path',lab.audit_sockets)
    finally:ok=lab.finish()
    print('Report:',work/'results.json',flush=True)
    return 0 if ok else 1
if __name__=='__main__':raise SystemExit(main())

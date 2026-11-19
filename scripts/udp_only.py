"""Linux amd64 test guard: terminate a child on any IP stream-socket syscall.

The filter only adds restrictions to the test child and its descendants.
It never changes the host firewall or weakens an existing sandbox.
"""
import ctypes
import os
import platform
import subprocess
import sys

def restrict_child():
    import resource
    class Filter(ctypes.Structure):
        _fields_=[('code',ctypes.c_ushort),('jt',ctypes.c_ubyte),('jf',ctypes.c_ubyte),('k',ctypes.c_uint)]
    class Program(ctypes.Structure):
        _fields_=[('length',ctypes.c_ushort),('filter',ctypes.POINTER(Filter))]
    # seccomp_data: syscall number at 0, args[0] at 16, args[1] at 24.
    code=(Filter*10)(
        Filter(0x20,0,0,0), Filter(0x15,0,7,41),
        Filter(0x20,0,0,16), Filter(0x15,1,0,2), Filter(0x15,0,4,10),
        Filter(0x20,0,0,24), Filter(0x54,0,0,15), Filter(0x15,0,1,1),
        Filter(0x06,0,0,0x00030000), Filter(0x06,0,0,0x7fff0000),
    )
    program=Program(len(code),code)
    libc=ctypes.CDLL(None,use_errno=True)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    if libc.prctl(38,1,0,0,0)!=0 or libc.prctl(22,2,ctypes.byref(program),0,0)!=0:
        raise OSError(ctypes.get_errno(),'cannot install UDP-only test filter')

def selftest():
    if os.name!='posix' or platform.system()!='Linux' or platform.machine() not in ('x86_64','amd64'):
        return {'status':'NOT_RUN','reason':'Linux amd64 seccomp test guard is unavailable'}
    try:
        udp=subprocess.run([sys.executable,'-c','import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(("127.0.0.1",0));s.close()'],preexec_fn=restrict_child,capture_output=True,timeout=5)
        tcp=subprocess.run([sys.executable,'-c','import socket;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)'],preexec_fn=restrict_child,capture_output=True,timeout=5)
        if udp.returncode!=0 or tcp.returncode!=-31:
            return {'status':'NOT_RUN','reason':'unexpected guard self-test result','udp_exit':udp.returncode,'tcp_exit':tcp.returncode}
        return {'status':'PASS','udp_exit':0,'tcp_exit':-31,'rule':'SIGSYS on socket(AF_INET/AF_INET6, SOCK_STREAM); allowed UDP'}
    except (OSError,subprocess.SubprocessError) as e:
        return {'status':'NOT_RUN','reason':str(e)}

if __name__=='__main__':
    import json
    print(json.dumps(selftest()))

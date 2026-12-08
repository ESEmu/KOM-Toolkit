# Credits: RETEX by d3vil401
"""Disassembler for the KOG/custom LuaJIT bytecode used by x2.exe.

Fork opcode numbering (slot -> stock mnemonic) derived from the newest build's
VM handler stream (see i1281/handlers.txt).  Instruction word layout:
  word = OP | A<<8 | B<<16 | C<<24
  D (16 bit) = (word >> 16) & 0xffff = B | C<<8
Operand roles follow stock LuaJIT: semantic B (bits 24..31), semantic C (bits 16..23).


"""
import struct, sys

MAGIC = b'\x1bKL\x82'

OPNAME = {
 0:'ISLT',1:'ISGE',2:'ISLE',3:'ISGT',4:'ISEQV',5:'ISNEV',6:'ISEQS',7:'ISNES',
 8:'ISEQN',9:'ISNEN',10:'ISEQP',11:'ISNEP',
 12:'MOV',13:'NOT',14:'UNM',15:'LEN',16:'ISTC',17:'ISFC',18:'IST',19:'ISF',
 20:'ISTYPE',21:'ISNUM',
 22:'KSTR',23:'KCDATA',24:'KSHORT',25:'KNUM',26:'KPRI',27:'KNIL',
 28:'ADDVN',29:'SUBVN',30:'MULVN',31:'DIVVN',32:'MODVN',
 33:'ADDNV',34:'SUBNV',35:'MULNV',36:'DIVNV',37:'MODNV',
 38:'ADDVV',39:'SUBVV',40:'MULVV',41:'DIVVV',42:'MODVV',
 43:'POW',44:'CAT',
 45:'CALLM',46:'CALL',47:'CALLMT',48:'CALLT',
 49:'ITERC',50:'ITERN',51:'VARG',52:'ISNEXT',
 53:'UGET',54:'USETV',55:'USETS',56:'USETN',57:'USETP',58:'UCLO',59:'FNEW',
 60:'TNEW',61:'TDUP',62:'GGET',63:'GSET',
 64:'TGETV',65:'TGETS',66:'TGETB',67:'TGETR',
 68:'TSETV',69:'TSETS',70:'TSETB',71:'TSETM',72:'TSETR',
 73:'RETM',74:'RET',75:'RET0',76:'RET1',
 77:'FORI',78:'JFORI',79:'FORL',80:'IFORL',81:'JFORL',
 82:'ITERL',83:'IITERL',84:'JITERL',85:'LOOP',86:'ILOOP',87:'JLOOP',88:'JMP',
}

# AD-format opcodes (16-bit D), everything else ABC (8-bit B and C).
AD_OPS = set(range(0,45)) - {44} | {52} | {58,59,60,61,62,63,71,73,74,75,76} | set(range(77,89))

class Reader:
    def __init__(self, data, pos=0):
        self.d=data; self.p=pos
    def byte(self):
        b=self.d[self.p]; self.p+=1; return b
    def mem(self,n):
        b=self.d[self.p:self.p+n]; self.p+=n
        if len(b)!=n: raise ValueError('truncated read')
        return b
    def uleb(self):
        v=0;s=0
        while True:
            b=self.byte(); v|=(b&0x7f)<<s
            if b<0x80: return v
            s+=7
            if s>35: raise ValueError('bad uleb')
    def uleb33(self):
        b=self.byte(); v=b>>1
        if v>=0x40:
            v&=0x3f; sh=-1
            while True:
                b=self.byte(); sh+=7; v|=(b&0x7f)<<sh
                if b<0x80: break
        return v

class Proto:
    __slots__=('index','rva','flags','numparams','framesize','sizeuv','sizekgc',
               'sizekn','sizebc','bytecode','uv','kgc','knum','end')
    def __repr__(self):
        return '<Proto %d @0x%x np=%d fs=%d nbc=%d kgc=%d kn=%d>'%(
            self.index,self.rva,self.numparams,self.framesize,self.sizebc,
            self.sizekgc,self.sizekn)

class Dump:
    def __init__(self, data, parse=True):
        self.data=data; self.flags=0; self.protos=[]
        if parse: self.parse()
    def parse(self):
        d=self.data
        if d[:4]!=MAGIC: raise ValueError('bad magic %s'%d[:4].hex())
        r=Reader(d,4)
        self.flags=r.uleb()
        if not (self.flags&0x02):
            n=r.uleb(); self.chunkname=r.mem(n)
        else:
            self.chunkname=b'(stripped)'
        idx=0
        while r.p<len(d):
            if d[r.p]==0:
                r.p+=1; break
            off=r.p
            length=r.uleb()
            pdata=r.p
            pt=self._proto(r,idx)
            if r.p!=pdata+length:
                raise ValueError('proto %d length mismatch: parsed %d expected %d'%(idx,r.p-pdata,length))
            pt.index=idx; pt.rva=off
            self.protos.append(pt); idx+=1
        self.footer=r.p
    def _ktabk(self,r):
        tp=r.uleb()
        if tp>=5:
            ln=tp-5; return ('str',r.mem(ln))
        if tp==3: return ('int',r.uleb())
        if tp==4:
            lo=r.uleb(); hi=r.uleb()
            return ('num',struct.unpack('<d',struct.pack('<II',lo,hi))[0])
        if tp==0: return ('nil',None)
        if tp==1: return ('false',None)
        if tp==2: return ('true',None)
        raise ValueError('bad ktabk type %d'%tp)
    def _ktab(self,r):
        na=r.uleb(); nh=r.uleb()
        arr=[self._ktabk(r) for _ in range(na)]
        hsh=[(self._ktabk(r),self._ktabk(r)) for _ in range(nh)]
        return ('tab',na,nh,arr,hsh)
    def _proto(self,r,idx):
        pt=Proto()
        pt.flags=r.byte(); pt.numparams=r.byte(); pt.framesize=r.byte(); pt.sizeuv=r.byte()
        pt.sizekgc=r.uleb(); pt.sizekn=r.uleb(); pt.sizebc=r.uleb()
        pt.bytecode=[struct.unpack('<I',r.mem(4))[0] for _ in range(pt.sizebc)]
        pt.uv=[struct.unpack('<H',r.mem(2))[0] for _ in range(pt.sizeuv)]
        pt.kgc=[]
        for _ in range(pt.sizekgc):
            tp=r.uleb()
            if tp>=5:
                pt.kgc.append(('str',r.mem(tp-5)))
            elif tp==0:
                pt.kgc.append(('child',None))
            elif tp==1:
                pt.kgc.append(self._ktab(r))
            elif tp in (2,3,4):
                lo=r.uleb(); hi=r.uleb(); extra=None
                if tp==4: extra=(r.uleb(),r.uleb())
                pt.kgc.append(('cdata',tp,lo,hi,extra))
            else:
                raise ValueError('bad kgc type %d at 0x%x'%(tp,r.p))
        pt.knum=[]
        for _ in range(pt.sizekn):
            isnum=r.d[r.p]&1
            lo=r.uleb33()
            if isnum:
                hi=r.uleb()
                pt.knum.append(('num',struct.unpack('<d',struct.pack('<II',lo,hi))[0]))
            else:
                pt.knum.append(('int',struct.unpack('<i',struct.pack('<I',lo&0xffffffff))[0]))
        pt.end=r.p
        return pt

def load(path):
    return Dump(open(path,'rb').read())

def dec_word(w):
    """Return (op, A, B, C, D) using stock LuaJIT field roles:
    A = byte1, B = byte3, C = byte2, D = word>>16."""
    op=w&0xff; A=(w>>8)&0xff; c=(w>>16)&0xff; b=(w>>24)&0xff
    D=(w>>16)&0xffff
    return op,A,b,c,D

JUMPS = {0,1,2,3,4,5,6,7,8,9,10,11,16,17,18,19,20,21,58,77,78,79,80,81,82,83,84,85,86,87,88}

def fmt_word(pt,w):
    op,A,B,C,D=dec_word(w)
    name=OPNAME.get(op,'OP_%02x'%op)
    if op in AD_OPS:
        extra=''
        if op in JUMPS:
            extra=' ->%d'%(D-0x8000)
        return '%-8s A=%-3d D=%-5d%-8s'%(name,A,D,extra)
    return '%-8s A=%-3d B=%-3d C=%-3d'%(name,A,B,C)

def dump_file(path, maxprotos=3):
    d=load(path)
    print('== %s size=%d flags=0x%x protos=%d'%(path,len(d.data),d.flags,len(d.protos)))
    for pt in d.protos[:maxprotos]:
        print(pt)
        for i,w in enumerate(pt.bytecode):
            print('%4d  %08x  %s'%(i,w,fmt_word(pt,w)))

if __name__=='__main__':
    dump_file(sys.argv[1], int(sys.argv[2]) if len(sys.argv)>2 else 3)

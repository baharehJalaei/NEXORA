"""Offline image-selection challenge. No third-party request or client-side answer.
A synthetic visual challenge is a development friction control, not a proven bot defence.
"""
import base64
from collections import deque
import secrets
import struct
from threading import Lock
import time
import zlib

from fastapi import HTTPException

RNG = secrets.SystemRandom()
SIZE = 96
TTL = 120
KINDS = {"lock":"قفل", "key":"کلید", "house":"خانه", "mail":"پاکت نامه"}


def picture(kind, rng=RNG):
    """Produce a raster PNG with independently randomized colour, position and background."""
    bg = rng.choice([(229,238,244),(238,235,222),(229,241,231),(239,226,239)])
    fg = rng.choice([(34,55,95),(53,76,53),(95,49,60),(34,80,89)])
    pixels = bytearray(bg * (SIZE*SIZE))
    dx,dy = rng.randint(-7,7),rng.randint(-7,7)
    def dot(x,y,c):
        if 0<=x<SIZE and 0<=y<SIZE:
            i=3*(y*SIZE+x)
            pixels[i:i+3]=bytes(c)
    for _ in range(500):
        x,y=rng.randrange(SIZE),rng.randrange(SIZE)
        dot(x,y,tuple(max(0,min(255,v+rng.randint(-22,12))) for v in bg))
    def disk(x,y,r,c=fg):
        x,y=x+dx,y+dy
        for a in range(x-r,x+r+1):
            for b in range(y-r,y+r+1):
                if (a-x)**2+(b-y)**2<=r*r:dot(a,b,c)
    def line(x,y,x2,y2,w=3):
        length=max(abs(x2-x),abs(y2-y),1)
        for k in range(length+1):
            disk(round(x+(x2-x)*k/length),round(y+(y2-y)*k/length),w)
    def rect(x,y,x2,y2,c=fg):
        for a in range(x,x2+1):
            for b in range(y,y2+1):dot(a+dx,b+dy,c)
    if kind=="lock":
        disk(48,32,20);disk(48,32,13,bg)
        rect(26,38,70,75);disk(48,52,5,bg);rect(46,52,50,62,bg)
    elif kind=="key":
        disk(30,34,19);disk(30,34,10,bg);line(42,45,73,74,5);line(62,64,70,56,4);line(70,72,78,64,4)
    elif kind=="house":
        line(18,43,48,17,5);line(48,17,78,43,5)
        rect(27,43,69,76);rect(43,54,55,76,bg);rect(31,49,39,58,bg)
    elif kind=="mail":
        rect(15,28,81,69);rect(20,33,76,64,bg)
        line(22,35,48,53,2);line(48,53,74,35,2)
    raw=b"".join(b"\0"+pixels[i:i+SIZE*3] for i in range(0,len(pixels),SIZE*3))
    def chunk(tag,data):
        return struct.pack(">I",len(data))+tag+data+struct.pack(">I",zlib.crc32(tag+data)&0xffffffff)
    png=b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",SIZE,SIZE,8,2,0,0,0))+chunk(b"IDAT",zlib.compress(raw))+chunk(b"IEND",b"")
    return "data:image/png;base64,"+base64.b64encode(png).decode("ascii")


def build_challenge():
    target=RNG.choice(list(KINDS))
    others=[k for k in KINDS if k!=target]
    kinds=[target]*3+[k for k in others for _ in range(2)]
    RNG.shuffle(kinds)
    return KINDS[target], [picture(k) for k in kinds], frozenset(i for i,k in enumerate(kinds) if k==target)


class CaptchaStore:
    def __init__(self):
        self.items={}
        self.issued=deque()
        self.lock=Lock()

    def issue(self,client):
        now=time.monotonic()
        with self.lock:
            self.issued=deque((at,ip) for at,ip in self.issued if now-at<60)
            self.items={i:r for i,r in self.items.items() if r[0]>now}
            if len(self.issued)>=180 or sum(ip==client for _,ip in self.issued)>=30 or len(self.items)>=600:
                raise HTTPException(429,"درخواست تصویر بیش از حد است؛ یک دقیقه صبر کنید.")
            self.issued.append((now,client))
        target,images,answer=build_challenge()
        cid=secrets.token_urlsafe(24)
        with self.lock:self.items[cid]=(now+TTL,client,answer)
        return {"id":cid,"prompt":"هر سه تصویر «"+target+"» را انتخاب کنید.","images":images,"expires_in":TTL}

    def verify(self,cid,selected,client):
        with self.lock:
            row=self.items.pop(cid,None)
        if not row or row[0]<=time.monotonic() or row[1]!=client or len(selected)!=3 or len(set(selected))!=3 or frozenset(selected)!=row[2]:
            raise HTTPException(422,"تشخیص تصویر صحیح نیست یا مهلت آن پایان یافته است. تصویر جدید را امتحان کنید.")

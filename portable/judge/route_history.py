"""Bounded, lossless archive of repeated public route observations."""
import hashlib
import os
import shutil
import sqlite3
import stat
import struct
from tempfile import TemporaryDirectory, TemporaryFile
import zlib
from contextlib import closing

from portable.integrity import HASH, Blocked, Invalid, inventory, regular, sha

NAME = "tool-route-observations.v2"
CHUNK = 64 * 1024
# This is a parser buffer for one structured observation record, not an
# allowance for opaque stdout/stderr or an extra delivery budget.
CONTROL_RECORD = 1024 * 1024
MAGIC = b"PRO2"


def names():
    from .public_boundary import ROUTE_HISTORY_FILES

    return tuple(sorted(ROUTE_HISTORY_FILES))


def header_format():
    # Network byte order. Before any decompression: sequence, logical
    # offset, compressed size, snapshot ID, result/body/prefix digests, and
    # one raw byte length per fixed artifact in lexical order.
    return struct.Struct(f"!4sQQQ16s32s32s32s{len(names())}Q")


def valid_receipt(row, cap):
    keys = {"format", "count", "bytes", "sha256", "artifact_bytes",
            "committed_raw_bytes", "committed_raw_sha256"}
    counts = ("count", "bytes", "artifact_bytes", "committed_raw_bytes")
    if (not isinstance(row,dict) or set(row)!=keys or row["format"]!=2
            or any(type(row[k]) is not int or not 0<=row[k]<=cap for k in counts)
            or any(not isinstance(row[k],str) or not HASH.fullmatch(row[k])
                   for k in ("sha256","committed_raw_sha256"))
            or row["committed_raw_bytes"]!=row["artifact_bytes"]+row["count"]*header_format().size
            or row["bytes"]<row["count"]*(header_format().size+1)):
        raise Invalid("Invalid route history count, receipt or delivery byte budget")


def file_blocks(stream, length):
    while length:
        block = stream.read(min(CHUNK,length))
        if not block:
            raise Invalid("Truncated route history frame or artifact")
        length -= len(block)
        yield block


def frames(stream, physical, cap):
    header = header_format()
    logical = count = 0
    while stream.tell()<physical:
        raw_header = stream.read(header.size)
        if len(raw_header)!=header.size:
            raise Invalid("Truncated route history frame header")
        magic,sequence,offset,stored,snapshot,result,body,prefix,*sizes = header.unpack(raw_header)
        count += 1
        if magic!=MAGIC or sequence!=count or offset!=logical:
            raise Invalid("Route history frame sequence, offset or digest differs")
        if not 0<stored<=physical-stream.tell():
            raise Invalid("Truncated route history frame or invalid compressed length")
        logical += header.size+sum(sizes)
        if logical>cap:
            raise Invalid("Route history exceeds the complete delivery byte budget")
        if any(size>CONTROL_RECORD for name,size in zip(names(),sizes) if name.endswith(".json")):
            raise Invalid("Route observation structured record exceeds the parser envelope")
        end=stream.tell()+stored
        yield raw_header,stored,snapshot,result,body,prefix,sizes
        stream.seek(end)


def logical_size(path, cap):
    """Read only fixed headers, for archive inventory before replay."""
    physical=regular(path).st_size
    if physical>cap:
        raise Invalid("Route history exceeds the complete delivery byte budget")
    total=0
    with path.open("rb") as stream:
        for header,_,*tail in frames(stream,physical,cap):
            total+=len(header)+sum(tail[-1])
    return total


def inflate(stream, stored, expected):
    """Decode exactly one gzip member without allocating by an input size."""
    decoder=zlib.decompressobj(wbits=31)
    try:
        for compressed in file_blocks(stream,stored):
            while compressed:
                data=decoder.decompress(compressed,min(CHUNK,expected+1))
                if len(data)>expected:
                    raise Invalid("Route history decompression exceeds the declared bytes")
                expected-=len(data)
                if decoder.unused_data:
                    raise Invalid("Unexpected trailing bytes or multiple gzip members in route frame")
                if data:
                    yield data
                compressed=decoder.unconsumed_tail
        if not decoder.eof or expected:
            raise Invalid("Truncated route history gzip member or wrong raw length")
    except zlib.error as error:
        raise Invalid("Invalid route history gzip member") from error


def strict_sizes(root, excluded):
    """Current regular bytes of projected archive members, with no content read."""
    if root in excluded:
        return 0
    info=root.lstat()
    if stat.S_ISDIR(info.st_mode):
        return sum(strict_sizes(path,excluded) for path in root.iterdir())
    return regular(root).st_size


class RouteHistory:
    def __init__(self,evidence,delivery_run=None, transient=None):
        self.evidence=evidence
        self.delivery_run=delivery_run
        self.transient=transient
        self.count=self.size=self.logical=self.artifacts=0
        self.digest=hashlib.sha256()
        self.prefix=hashlib.sha256()
        self.node=None

    def allowance(self, folder, path):
        from portable.delivery import CAP, RAW_COMPONENTS

        excluded={folder,path,self.transient}
        if self.delivery_run is None:
            ordinary=strict_sizes(self.evidence,excluded)
        else:
            roots=("frozen/task","frozen/seal.json",*RAW_COMPONENTS)
            ordinary=sum(strict_sizes(item,excluded) for key in roots
                         if (item:=self.delivery_run/key).exists() or item.is_symlink())
        return CAP-ordinary

    def append(self,reference, *, remaining=None):
        from .public_boundary import route_opener, valid_snapshot_id

        snapshot=valid_snapshot_id(reference["snapshot_id"])
        path=self.evidence/NAME
        folder=self.evidence/snapshot
        sizes_header=header_format()
        allowance=self.allowance(folder,path)
        if self.logical+sizes_header.size>allowance:
            raise Blocked("Route history exceeds the complete delivery byte budget")
        entries=inventory(folder,cap=allowance-self.logical-sizes_header.size)
        artifacts=names()
        if set(entries)!=set(artifacts) or entries["RESULT.json"]["sha256"]!=reference["sha256"]:
            raise Invalid("Missing or changed route observation artifacts before retention")
        sizes=[entries[name]["bytes"] for name in artifacts]
        body_bytes=sum(sizes)
        logical=sizes_header.size+body_bytes
        body=hashlib.sha256()
        prefix=self.prefix.copy()
        digest=self.digest.copy()
        compressed=zlib.compressobj(wbits=31)
        with TemporaryFile(dir=self.evidence) as frame:
            def stage(data):
                if not data:
                    return
                if frame.tell()+len(data)+sizes_header.size+self.size>allowance:
                    raise Blocked("Route history exceeds the complete delivery byte budget")
                if len(data)>shutil.disk_usage(self.evidence).free:
                    raise Blocked("Insufficient space for the current route observation")
                frame.write(data)

            for name,size in zip(artifacts,sizes):
                source=folder/name
                row=entries[name]
                if row["executable"] or name.endswith(".json") and size>CONTROL_RECORD:
                    raise Invalid("Invalid structured or executable route history artifact")
                artifact=hashlib.sha256()
                with source.open("rb") as stream:
                    for chunk in file_blocks(stream,size):
                        if remaining is not None:
                            remaining("route_evidence_encoding")
                        artifact.update(chunk)
                        body.update(chunk)
                        stage(compressed.compress(chunk))
                    if stream.read(1) or artifact.hexdigest()!=row["sha256"]:
                        raise Invalid("Route observation changed while writing its history")
            stage(compressed.flush())
            stored=frame.tell()
            header=sizes_header.pack(MAGIC,self.count+1,self.logical,stored,bytes.fromhex(snapshot),
                                     bytes.fromhex(reference["sha256"]),body.digest(),prefix.digest(),*sizes)
            if max(self.logical+logical,self.size+len(header)+stored)>self.allowance(folder,path):
                raise Blocked("Route history exceeds the complete delivery byte budget")
            if len(header)+stored>shutil.disk_usage(self.evidence).free:
                raise Blocked("Insufficient space to commit route history while retaining the original")
            frame.seek(0)
            mode="r+b" if self.count else "xb"
            key=None
            journal=open(path,mode,opener=route_opener,buffering=0)
            try:
                with journal:
                    node=os.fstat(journal.fileno())
                    key=(node.st_dev,node.st_ino)
                    observed=regular(path)
                    if (node.st_nlink!=1 or node.st_size!=self.size or self.node not in (None,key)
                            or (observed.st_dev,observed.st_ino)!=key):
                        raise Invalid("Route history file was replaced or modified")
                    journal.seek(self.size)
                    try:
                        if journal.write(header)!=len(header):
                            raise OSError("Short route history header write")
                        digest.update(header)
                        for chunk in file_blocks(frame,stored):
                            if remaining is not None:
                                remaining("route_evidence_commit")
                            if journal.write(chunk)!=len(chunk):
                                raise OSError("Short route history payload write")
                            digest.update(chunk)
                        journal.flush()
                        os.fsync(journal.fileno())
                    except BaseException as error:
                        try:
                            # The source directory is still intact. Roll back
                            # only the uncommitted suffix of this same node.
                            journal.seek(self.size)
                            journal.truncate()
                            os.fsync(journal.fileno())
                        except BaseException as rollback:
                            error.add_note(f"Route history suffix rollback separately failed: {rollback}")
                        raise
            except BaseException as error:
                if not self.count:
                    try:
                        current=regular(path)
                        if current.st_size==0 and key==(current.st_dev,current.st_ino):
                            path.unlink()
                    except BaseException as cleanup:
                        error.add_note(f"Empty route history cleanup separately failed: {cleanup}")
                raise

        # Commit in-memory state only after a synced complete frame. The
        # prefix commit includes the ordered header and exact payload digest.
        prefix.update(header)
        self.node=key
        self.digest=digest
        self.prefix=prefix
        self.count+=1
        self.size+=len(header)+stored
        self.logical+=logical
        self.artifacts+=body_bytes
        shutil.rmtree(folder)

    def receipt(self):
        return {"format":2,"count":self.count,"sha256":self.digest.hexdigest(),"bytes":self.size,
                "artifact_bytes":self.artifacts,"committed_raw_bytes":self.logical,
                "committed_raw_sha256":self.prefix.hexdigest()}


def restore(files, sizes, stream, stored, scratch, body_sha):
    """Restore a frame to a bounded-memory scratch file and inventory each artifact."""
    blocks=iter(inflate(stream,stored,sum(sizes)))
    pending=memoryview(b"")
    entries,locations={},{}
    body=hashlib.sha256()
    for name,length in zip(files,sizes):
        locations[name]=(scratch.tell(),length)
        digest=hashlib.sha256()
        left=length
        while left:
            if not pending:
                pending=memoryview(next(blocks,b""))
                if not pending:
                    raise Invalid("Missing restored route observation bytes")
            part=pending[:left]
            pending=pending[len(part):]
            left-=len(part)
            scratch.write(part)
            digest.update(part)
            body.update(part)
        entries[name]={"type":"file","bytes":length,"sha256":digest.hexdigest(),"executable":False}
    if pending or next(blocks,None) is not None or body.digest()!=body_sha:
        raise Invalid("Restored route history bytes differ from the frame")
    return entries,locations


def read_control(scratch, offset, length):
    scratch.seek(offset)
    return scratch.read(length)


def lines(scratch, offset, length):
    scratch.seek(offset)
    while length:
        # macOS interface and IPv4 route rows are text records. Binary stderr
        # is restored and hashed but is never interpreted as a route row.
        row=scratch.readline(min(length,CHUNK+1))
        if not row or len(row)>CHUNK:
            raise Invalid("Invalid macOS route text record")
        length-=len(row)
        yield row.decode("utf-8").rstrip("\r\n")


def verify(evidence, summary, scope, origin, initial):
    from portable.delivery import CAP
    from portable.integrity import parse
    from portable.network_controls import HOST_CLOCK,time_span
    from .public_boundary import replay_route_observation,source_file_sha

    valid_receipt(summary,CAP)
    path=evidence/NAME
    if not summary["count"]:
        if path.exists() or path.is_symlink() or summary!=RouteHistory(evidence).receipt():
            raise Invalid("Unexpected route history without observations")
        return
    if regular(path).st_size!=summary["bytes"] or sha(path)!=summary["sha256"]:
        raise Invalid("Route history bytes differ from the receipt")
    if logical_size(path,CAP)!=summary["committed_raw_bytes"]:
        raise Invalid("Route history count or declared bytes differ before decompression")
    source_sha=source_file_sha()
    count=0
    prefix=hashlib.sha256()
    previous=initial.samples[-1]["end"]
    with (path.open("rb") as stream,TemporaryFile() as scratch,TemporaryDirectory() as index,
          closing(sqlite3.connect(index+"/snapshots.db")) as seen):
        seen.execute("CREATE TABLE snapshot (id BLOB PRIMARY KEY) WITHOUT ROWID")
        for header,stored,snapshot,result,body_sha,prefix_sha,sizes in frames(stream,summary["bytes"],CAP):
            snapshot_id=snapshot.hex()
            if count>=summary["count"] or prefix.digest()!=prefix_sha:
                raise Invalid("Route history count or committed prefix differs")
            try:
                seen.execute("INSERT INTO snapshot (id) VALUES (?)",(snapshot,))
            except sqlite3.IntegrityError as error:
                raise Invalid("Duplicate route history snapshot identity") from error
            scratch.seek(0)
            scratch.truncate()
            available=os.fstatvfs(scratch.fileno())
            if sum(sizes)>available.f_bavail*available.f_frsize:
                raise Invalid("Insufficient scratch space to restore this bounded route frame")
            entries,locations=restore(names(),sizes,stream,stored,scratch,body_sha)
            def artifact(name):
                return read_control(scratch,*locations[name])
            stage=parse(artifact("plan.json").decode())["scope"]["stage"]
            if stage not in {"public-tool-poll","public-recheck"}:
                raise Invalid("Unexpected stage in retained tool route history")
            replay=replay_route_observation(artifact,entries,{"snapshot_id":snapshot_id,"sha256":result.hex()},
                                            {**scope,"stage":stage},origin,source_sha,
                                            text_lines=lambda name: lines(scratch,*locations[name]))
            if replay!=initial or not time_span(previous,replay.samples[0]["start"],HOST_CLOCK):
                raise Invalid("Route history changed or is out of observation order")
            previous=replay.samples[-1]["end"]
            count+=1
            prefix.update(header)
    if (count!=summary["count"] or sha(path)!=summary["sha256"]
            or prefix.hexdigest()!=summary["committed_raw_sha256"]):
        raise Invalid("Route history count or bytes changed during replay")

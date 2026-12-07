"""Validate the bounded Darwin loader observations made by the native launcher."""
import ctypes
import os
from pathlib import Path
import re
import sys

from .integrity import Blocked, Invalid, sha

TRACE = re.compile(r"^dyld\[(\d+)\]:\s+(?:<([A-Fa-f0-9-]+)>\s+)?(/.+)$")
ACTIVE_CALLBACKS=[]
SEARCH = {"DYLD_LIBRARY_PATH","DYLD_FALLBACK_LIBRARY_PATH","DYLD_FRAMEWORK_PATH",
          "DYLD_FALLBACK_FRAMEWORK_PATH","DYLD_INSERT_LIBRARIES","DYLD_ROOT_PATH",
          "DYLD_VERSIONED_LIBRARY_PATH","DYLD_VERSIONED_FRAMEWORK_PATH","LD_LIBRARY_PATH","LD_PRELOAD"}


def check_search(env):
    if any(env.get(key) for key in SEARCH):
        raise Blocked("Unapproved native loader search or injection override")


class DarwinImages:
    def __init__(self,*,track=False):
        if sys.platform!="darwin":
            raise Blocked("Only the Darwin native loader observation is defined")
        self.api=ctypes.CDLL(None)
        self.api._dyld_image_count.restype=ctypes.c_uint32
        self.api._dyld_get_image_name.argtypes=[ctypes.c_uint32]
        self.api._dyld_get_image_name.restype=ctypes.c_char_p
        self.api._dyld_get_image_header.argtypes=[ctypes.c_uint32]
        self.api._dyld_get_image_header.restype=ctypes.c_void_p
        self.api._dyld_shared_cache_contains_path.argtypes=[ctypes.c_char_p]
        self.api._dyld_shared_cache_contains_path.restype=ctypes.c_bool
        self.api._dyld_get_shared_cache_uuid.argtypes=[ctypes.POINTER(ctypes.c_ubyte)]
        self.api._dyld_get_shared_cache_uuid.restype=ctypes.c_bool
        cache=(ctypes.c_ubyte*16)()
        if not self.api._dyld_get_shared_cache_uuid(cache):
            raise Blocked("The current Darwin shared-cache identity is unknown")
        self.cache=bytes(cache).hex()
        self.observed={}
        self.unresolved=set()
        callback_type=ctypes.CFUNCTYPE(None,ctypes.c_void_p,ctypes.c_ssize_t)
        if track:
            self.callback=callback_type(self.add_image)
            ACTIVE_CALLBACKS.append(self.callback)
            self.api._dyld_register_func_for_add_image.argtypes=[callback_type]
            self.api._dyld_register_func_for_add_image(self.callback)

    def add_image(self,header,_slide):
        for i in range(self.api._dyld_image_count()):
            if self.api._dyld_get_image_header(i)==header:
                name=self.api._dyld_get_image_name(i)
                if name:
                    self.observed[header]=os.fsdecode(name)
                    return
        self.unresolved.add(header)

    def cached(self,path):
        return self.api._dyld_shared_cache_contains_path(os.fsencode(path))

    def snapshot(self):
        if self.unresolved:
            raise Blocked("A loaded Darwin image could not be resolved at the loader event")
        return sorted(set(self.observed.values()))


def fingerprint(path,allowed,images,*,system_programs=None):
    from .runtime_binding import system_program

    system = system_programs or {}
    lexical=Path(path)
    if not lexical.is_absolute() or ".." in lexical.parts:
        raise Invalid("Unresolved native image path")
    if path in system:
        binding = system_program(lexical,approved=system[path])
        return {"path":path,"resolved":path,"kind":"file","sha256":binding["sha256"],
                "system_program":binding}
    if lexical.is_relative_to("/usr/lib") or lexical.is_relative_to("/System/Library"):
        if not images.cached(path):
            raise Blocked("Darwin system image was not proved in the running shared cache")
        return {"path":path,"kind":"darwin_shared_cache","cache_uuid":images.cache}
    actual=lexical.resolve(strict=True)
    if str(actual) in system or not any(actual.is_relative_to(root) for root in allowed):
        raise Invalid("Unexpected native image outside the reviewed dependency roots")
    return {"path":path,"resolved":str(actual),"kind":"file","sha256":sha(actual)}


def trace_receipt(raw,allowed,images,*,expected_programs,system_programs=None):
    observations={}
    for line in raw.splitlines():
        match=TRACE.fullmatch(line)
        if match:
            pid,uuid,path=match.groups()
            observations.setdefault(pid,{})[path]={
                **fingerprint(path,allowed,images,system_programs=system_programs),"loader_image_uuid":uuid}
    all_paths={Path(row.get("resolved",row["path"])) for values in observations.values() for row in values.values()}
    if not observations or not {Path(value) for value in expected_programs} <= all_paths:
        raise Blocked("Actual child loader trace does not attest every required native executable")
    return {"cache_uuid":images.cache,"pid_images":observations}

#!/usr/bin/env python3
"""Build the isolated service for production C control and model tests."""
import argparse
import os
from pathlib import Path
import subprocess

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("out",type=Path,nargs="?",default=ROOT/"target/c-control/fixture")
    args=p.parse_args()
    args.out.parent.mkdir(exist_ok=True,parents=True)
    subprocess.run([os.environ.get("CXX","c++"),"-g","-std=c++17","-O1","-Werror","-Wall",
        "-Wextra","-pthread","-fno-omit-frame-pointer","-Wl,--export-dynamic","-DAIDBG_TEST_OPERATIONS",
        ROOT/"tests/extended_c.cc",HERE/"service.cc",ROOT/"tests/extended_c_transfer.cc",
        "-o",args.out],check=True)

# -*- coding: utf-8 -*-
"""Vendor:product list of every ground-truth package that has a declared CPE (in-image control file or official index /
Makefile map), over all downloaded campaign images. Writes products_all.txt (input of fetch_nvd.py)."""
import glob, json, os, sys, tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
cm = json.load(open(os.path.join(HERE, "dataset", "cpe_map.json"), encoding="utf-8"))
prods = set()
for f in glob.glob(os.path.join(ROOT, "kaggle_out", "s*", "main", "*.tar.gz")):
    tag = os.path.basename(f)[:-7]
    rel = tag.split("_")[0]
    with tarfile.open(f) as tf:
        try:
            g = json.load(tf.extractfile("%s/groundtruth.json" % tag))
        except KeyError:
            continue
    for n in g["packages"]:
        if n == "kernel" or n.startswith("kmod-"):
            continue
        c = g.get("control_cpe", {}).get(n) or cm.get(rel, {}).get(n)
        if c:
            p = c.replace("cpe:/", "").replace("cpe:2.3:", "").split(":")
            if len(p) >= 3:
                prods.add("%s:%s" % (p[1], p[2]))
open(os.path.join(HERE, "products_all.txt"), "w").write("\n".join(sorted(prods)) + "\n")
print(len(prods), sorted(prods))

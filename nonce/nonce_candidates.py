import pandas as pd

df = pd.read_csv("./output/urls_with_csp.csv")
hdr = df.get("csp_header_value", "").fillna("").astype(str)
meta = df.get("meta_csp", "").fillna("").astype(str)
rep  = df.get("csp_report_only_value", "").fillna("").astype(str)

eff = hdr.where(hdr.str.len()>0, meta)
eff = eff.where(eff.str.len()>0, rep)

candidates = df[eff.str.contains(r"nonce-|\'strict-dynamic\'", case=False, regex=True, na=False)]
print("Total rows:", len(df))
print("Nonce/strict-dynamic candidates:", len(candidates))
print(candidates[["final_url","url","csp_header_value"]].head(10))

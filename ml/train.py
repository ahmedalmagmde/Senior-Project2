import pandas as pd, numpy as np, re, json, joblib
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import precision_score, recall_score, f1_score, accuracy_score, confusion_matrix, roc_auc_score
def norm(u):
    u = u.strip().lower(); u = re.sub(r"^[a-z]+://", "", u); u = re.sub(r"^www\d*\.", "", u); return u[:300]
def host(x): return re.split(r"[/?#]", x, 1)[0]
df = pd.read_csv("data.csv", on_bad_lines="skip").dropna().drop_duplicates("url")
df["x"] = df.url.map(norm); df["y"] = (df.label == "bad").astype(int); df["bare"] = df.x.map(lambda s: host(s) == s.rstrip("/"))
print("bare share good/bad:", df[df.y==0].bare.mean().round(3), df[df.y==1].bare.mean().round(3))
tr, te = train_test_split(df, test_size=0.2, random_state=42, stratify=df.y)
# augmentation: bare-domain versions of legitimate URLs (train only), and a path-version of bad bare domains is NOT added
aug = pd.DataFrame({"x": tr[tr.y==0].x.map(host).drop_duplicates(), "y": 0})
trn = pd.concat([tr[["x","y"]], aug]).sample(frac=1, random_state=1)
print("train", len(tr), "+aug", len(aug))
hv = HashingVectorizer(analyzer="char", ngram_range=(3,5), n_features=2**19, alternate_sign=False, norm="l2", binary=True)
clf = LogisticRegression(C=20, max_iter=300, solver="liblinear").fit(hv.transform(trn.x), trn.y)
# test: original + bare-version of test goods
te_bare_good = pd.DataFrame({"x": te[te.y==0].x.map(host).drop_duplicates(), "y": 0})
def ev(d, th=0.5):
    p = clf.predict_proba(hv.transform(d.x))[:,1]; pr = (p>=th).astype(int)
    return dict(n=len(d), accuracy=accuracy_score(d.y,pr), precision=precision_score(d.y,pr), recall=recall_score(d.y,pr), f1=f1_score(d.y,pr), auc=roc_auc_score(d.y,p), cm=confusion_matrix(d.y,pr).tolist())
full = pd.concat([te[["x","y"]], te_bare_good])
out = {"overall_original_test": ev(te), "overall_plus_bare_good": ev(full), "bare_only": ev(te[te.bare]), "path_only": ev(te[~te.bare]),
       "good_bare_false_positive_rate": float((clf.predict_proba(hv.transform(te_bare_good.x))[:,1] >= 0.5).mean()),
       "train": len(trn), "test": len(te)}
for k in ("overall_original_test","overall_plus_bare_good","bare_only","path_only"): print(k, {a:(round(b,4) if not isinstance(b,list) else b) for a,b in out[k].items()})
print("FPR on bare legit domains:", round(out["good_bare_false_positive_rate"],4))
joblib.dump({"clf": clf}, "model.joblib", compress=9); json.dump(out, open("metrics.json","w"), indent=1)
tests = ["https://www.google.com","https://github.com/ahmedalmagmde/Senior-Project2","https://absher.sa","https://www.stc.com.sa/wps/portal/stc","https://www.alrajhibank.com.sa/ar/personal","https://www.bpcs.edu.sa","https://railway.com/pricing","https://www.microsoft.com","https://www.snapchat.com","https://www.moe.gov.sa",
 "http://paypal-security-update.xyz/auth?user=test","https://secure-paypal-verify-login.com","https://xk3j9q2zvb7w1pl8.xyz/verify?token=a1b2","http://absher-gov-sa.verify-account.top/login","https://www.stc-pay-update.click/confirm","https://apple-id-locked.support-center.icu/signin","http://example.com/login","https://paypal.com-verify.account-update.net","http://secure-bankalrajhi-login.com"]
for u in tests: print(round(float(clf.predict_proba(hv.transform([norm(u)]))[0,1]),3), u)

# export lightweight weights used by api.py (no pickle, independent of scikit-learn version)
import numpy as np
np.savez_compressed("../model.npz", coef=clf.coef_[0].astype(np.float32), intercept=np.float32(clf.intercept_[0]))

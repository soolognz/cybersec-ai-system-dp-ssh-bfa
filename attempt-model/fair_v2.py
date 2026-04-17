#!/usr/bin/env python3
"""FAIR COMPARISON v2: ALL 3 MODELS = 60 CONFIGS EACH"""
import os, json, time, warnings
import numpy as np
import pandas as pd
from itertools import product, combinations
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    roc_auc_score, average_precision_score, f1_score,
    precision_score, recall_score, confusion_matrix
)
warnings.filterwarnings("ignore")

BASE = "/opt/ssh-ai/pipeline"
OUT  = "/opt/ssh-ai/attempt-model"

FEAT14 = [
    "fail_count", "unique_usernames", "fail_rate",
    "avg_time_between_events", "min_time_between_events",
    "invalid_user_count", "unique_ports", "max_retries_flag",
    "event_density", "username_entropy", "has_accepted",
    "pam_fail_count", "disconnect_count", "total_events",
]
EVAL_PHASES = [
    (1,1,"1:1 (balanced)"), (1,3,"1:3 (attack-heavy)"),
    (3,1,"3:1 (normal-heavy)"), (10,1,"10:1 (realistic)"),
    (20,1,"20:1 (extreme)"),
]

def evaluate(model, X, y_true):
    raw = model.predict(X)
    scores = model.decision_function(X)
    y_pred = np.where(raw == 1, "normal", "attack")
    y_bin = np.where(y_true == "attack", 1, 0)
    f1  = f1_score(y_true, y_pred, pos_label="attack", zero_division=0)
    pre = precision_score(y_true, y_pred, pos_label="attack", zero_division=0)
    rec = recall_score(y_true, y_pred, pos_label="attack", zero_division=0)
    cm  = confusion_matrix(y_true, y_pred, labels=["normal", "attack"])
    tn,fp,fn,tp = cm.ravel()
    fpr = fp/(fp+tn) if (fp+tn)>0 else 0
    try: auc_roc = roc_auc_score(y_bin, -scores)
    except: auc_roc = 0.5
    try: auc_pr = average_precision_score(y_bin, -scores)
    except: auc_pr = 0.5
    return {"AUC-ROC":round(auc_roc,4),"AUC-PR":round(auc_pr,4),
            "F1":round(f1,4),"Precision":round(pre,4),"Recall":round(rec,4),
            "FPR":round(fpr,4),"TP":int(tp),"TN":int(tn),"FP":int(fp),"FN":int(fn)}

def mcnemar_test(y_true, pa, pb):
    from scipy.stats import chi2 as chi2_dist
    ca=(pa==y_true); cb=(pb==y_true)
    b=int(np.sum(ca & ~cb)); c=int(np.sum(~ca & cb))
    if b+c==0: return 0.0, 1.0, b, c
    chi2 = (abs(b-c)-1)**2 / (b+c)
    p = 1 - chi2_dist.cdf(chi2, df=1)
    return round(chi2,4), round(p,6), b, c

def main():
    sim = pd.read_csv(BASE+"/data/simulation_features.csv", parse_dates=["window_start"])
    hp  = pd.read_csv(BASE+"/data/honeypot_features.csv", parse_dates=["window_start"])
    hp_normal = hp[hp["label"]=="normal"].copy()
    hp_attack = hp[hp["label"]=="attack"].sort_values("window_start").reset_index(drop=True)
    sim_sorted = sim.sort_values("window_start").reset_index(drop=True)

    n_sim = len(sim_sorted)
    sim_train = sim_sorted.iloc[:int(n_sim*0.70)]
    sim_val   = sim_sorted.iloc[int(n_sim*0.70):int(n_sim*0.85)]
    sim_test  = sim_sorted.iloc[int(n_sim*0.85):]

    hp_ns = hp_normal.sort_values("window_start").reset_index(drop=True)
    n_hpn = len(hp_ns)
    hpn_train = hp_ns.iloc[:int(n_hpn*0.70)]
    hpn_val   = hp_ns.iloc[int(n_hpn*0.70):int(n_hpn*0.85)]
    hpn_test  = hp_ns.iloc[int(n_hpn*0.85):]

    n_hpa = len(hp_attack)
    hpa_val  = hp_attack.iloc[:n_hpa//2]
    hpa_test = hp_attack.iloc[n_hpa//2:]

    train_normal = pd.concat([sim_train, hpn_train], ignore_index=True)
    train_normal = train_normal.sample(frac=1, random_state=42).reset_index(drop=True)

    val_normal = pd.concat([sim_val, hpn_val], ignore_index=True)
    val_atk_n = min(len(val_normal), len(hpa_val))
    val_atk = hpa_val.sample(n=val_atk_n, random_state=42)
    val_set = pd.concat([val_normal, val_atk], ignore_index=True)
    test_normal = pd.concat([sim_test, hpn_test], ignore_index=True)

    scaler = StandardScaler()
    X_train = scaler.fit_transform(train_normal[FEAT14].values)
    X_val = scaler.transform(val_set[FEAT14].values)
    y_val = val_set["label"].values

    print("=" * 80)
    print("FAIR COMPARISON v2: ALL 3 = 60 CONFIGS EACH")
    print("  Train: %d mixed (sim=%d + hp_norm=%d)" % (len(train_normal), len(sim_train), len(hpn_train)))
    print("=" * 80)

    best_params = {}

    # IF: 6 x 5 x 2 = 60
    print("\n--- IF (60 configs: 6 contam x 5 n_est x 2 max_samp) ---")
    best_f1_if = 0
    if_configs = list(product(
        [0.001, 0.005, 0.01, 0.02, 0.05, 0.1],
        [100, 150, 200, 250, 300],
        ["auto", 0.5],
    ))
    for c, n_est, ms in if_configs:
        m = IsolationForest(n_estimators=n_est, contamination=c, max_samples=ms, random_state=42, n_jobs=-1)
        m.fit(X_train)
        pred = np.where(m.predict(X_val)==1, "normal", "attack")
        f1 = f1_score(y_val, pred, pos_label="attack", zero_division=0)
        if f1 > best_f1_if:
            best_f1_if = f1
            best_params["IF"] = {"contamination":c, "n_estimators":n_est, "max_samples":ms}
            print("  c=%.3f n=%d ms=%s: F1=%.4f [BEST]" % (c, n_est, ms, f1))

    # OCSVM: 6 x 5 x 2 = 60
    print("\n--- OCSVM (60 configs: 6 nu x 5 gamma x 2 kernel) ---")
    best_f1_svm = 0
    svm_configs = list(product(
        [0.001, 0.005, 0.01, 0.02, 0.05, 0.1],
        ["scale", "auto", 0.01, 0.1, 1.0],
        ["rbf", "sigmoid"],
    ))
    for nu, gamma, kernel in svm_configs:
        try:
            m = OneClassSVM(kernel=kernel, gamma=gamma, nu=nu)
            m.fit(X_train)
            pred = np.where(m.predict(X_val)==1, "normal", "attack")
            f1 = f1_score(y_val, pred, pos_label="attack", zero_division=0)
            if f1 > best_f1_svm:
                best_f1_svm = f1
                best_params["OCSVM"] = {"nu":nu, "gamma":gamma, "kernel":kernel}
                print("  nu=%.3f g=%s k=%s: F1=%.4f [BEST]" % (nu, gamma, kernel, f1))
        except: pass

    # LOF: 5 x 6 x 2 = 60
    print("\n--- LOF (60 configs: 5 k x 6 contam x 2 metric) ---")
    best_f1_lof = 0
    lof_configs = list(product(
        [3, 5, 10, 20, 50],
        [0.001, 0.005, 0.01, 0.02, 0.05, 0.1],
        ["euclidean", "manhattan"],
    ))
    for k, c, metric in lof_configs:
        try:
            m = LocalOutlierFactor(n_neighbors=k, contamination=c, novelty=True, metric=metric, n_jobs=-1)
            m.fit(X_train)
            pred = np.where(m.predict(X_val)==1, "normal", "attack")
            f1 = f1_score(y_val, pred, pos_label="attack", zero_division=0)
            if f1 > best_f1_lof:
                best_f1_lof = f1
                best_params["LOF"] = {"n_neighbors":k, "contamination":c, "metric":metric}
                print("  k=%d c=%.3f m=%s: F1=%.4f [BEST]" % (k, c, metric, f1))
        except: pass

    print("\n  EQUAL GRID: IF=%d  OCSVM=%d  LOF=%d" % (len(if_configs), len(svm_configs), len(lof_configs)))
    print("  Best val F1: IF=%.4f  OCSVM=%.4f  LOF=%.4f" % (best_f1_if, best_f1_svm, best_f1_lof))
    print("  Params:", json.dumps(best_params, default=str))

    # Train final
    bp = best_params
    models = {}
    models["IF"] = IsolationForest(n_estimators=bp["IF"]["n_estimators"],
        contamination=bp["IF"]["contamination"], max_samples=bp["IF"]["max_samples"],
        random_state=42, n_jobs=-1)
    models["IF"].fit(X_train)
    models["OCSVM"] = OneClassSVM(kernel=bp["OCSVM"]["kernel"],
        gamma=bp["OCSVM"]["gamma"], nu=bp["OCSVM"]["nu"])
    models["OCSVM"].fit(X_train)
    models["LOF"] = LocalOutlierFactor(n_neighbors=bp["LOF"]["n_neighbors"],
        contamination=bp["LOF"]["contamination"], metric=bp["LOF"]["metric"],
        novelty=True, n_jobs=-1)
    models["LOF"].fit(X_train)
    model_names = ["IF", "OCSVM", "LOF"]

    # TEST A: Multi-phase
    print("\n" + "=" * 80)
    print("TEST A: Multi-phase (5 ratios)")
    print("=" * 80)
    phase_results = {}
    for n_r, a_r, desc in EVAL_PHASES:
        nc = len(test_normal)
        ac = min(int(nc*a_r/n_r), len(hpa_test))
        if ac < 5: continue
        a_s = hpa_test.sample(n=ac, random_state=42)
        pdf = pd.concat([test_normal, a_s], ignore_index=True)
        Xp = scaler.transform(pdf[FEAT14].values)
        yp = pdf["label"].values
        print("\n  %s (normal=%d, attack=%d)" % (desc, nc, ac))
        pm = {}
        for name in model_names:
            met = evaluate(models[name], Xp, yp)
            pm[name] = met
            print("    %-8s AUC-ROC=%.4f  AUC-PR=%.4f  F1=%.4f  Prec=%.4f  Rec=%.4f  FPR=%.4f" %
                  (name, met["AUC-ROC"],met["AUC-PR"],met["F1"],met["Precision"],met["Recall"],met["FPR"]))
        phase_results[desc] = pm

    print("\n  --- AVERAGE ---")
    avg = {}
    for name in model_names:
        a = {}
        for mk in ["AUC-ROC","AUC-PR","F1","Precision","Recall","FPR"]:
            a[mk] = round(np.mean([phase_results[p][name][mk] for p in phase_results]), 4)
        avg[name] = a
        print("    %-8s AUC-ROC=%.4f  AUC-PR=%.4f  F1=%.4f  Prec=%.4f  Rec=%.4f  FPR=%.4f" %
              (name,a["AUC-ROC"],a["AUC-PR"],a["F1"],a["Precision"],a["Recall"],a["FPR"]))

    # TEST B: HP-only
    print("\n" + "=" * 80)
    print("TEST B: HP-ONLY (behavior detection proof)")
    print("=" * 80)
    hpn_test_X = scaler.transform(hpn_test[FEAT14].values)
    hp_atk_s = hpa_test.sample(n=min(len(hpn_test), len(hpa_test)), random_state=42)
    hpo_df = pd.concat([hpn_test, hp_atk_s.head(len(hpn_test))], ignore_index=True)
    Xhpo = scaler.transform(hpo_df[FEAT14].values)
    yhpo = hpo_df["label"].values
    hp_res = {}
    for name in model_names:
        met = evaluate(models[name], Xhpo, yhpo)
        hnp = np.where(models[name].predict(hpn_test_X)==1,"normal","attack")
        corr = int((hnp=="normal").sum())
        met["HP_normal_correct"] = corr
        met["HP_normal_total"] = len(hpn_test)
        met["HP_normal_pct"] = round(corr/len(hpn_test)*100, 1)
        hp_res[name] = met
        print("  %-8s AUC=%.4f  F1=%.4f  HP_norm=%d/%d (%.1f%%)" %
              (name, met["AUC-ROC"], met["F1"], corr, len(hpn_test), met["HP_normal_pct"]))

    # McNemar
    print("\n" + "=" * 80)
    print("McNEMAR (1:1)")
    print("=" * 80)
    ab = min(len(test_normal), len(hpa_test))
    asb = hpa_test.sample(n=ab, random_state=42)
    bdf = pd.concat([test_normal, asb.head(len(test_normal))], ignore_index=True)
    Xb = scaler.transform(bdf[FEAT14].values)
    yb = bdf["label"].values
    prd = {}
    for name in model_names:
        prd[name] = np.where(models[name].predict(Xb)==1,"normal","attack")
    mcn = []
    for a, b in combinations(model_names, 2):
        chi2, pval, bo, co = mcnemar_test(yb, prd[a], prd[b])
        sig = "YES" if pval < 0.05 else "NO"
        print("  %s vs %s: chi2=%.4f  p=%.6f  sig=%s  (b=%d, c=%d)" % (a,b,chi2,pval,sig,bo,co))
        mcn.append({"pair":"%s vs %s"%(a,b),"chi2":chi2,"p":pval,"sig":pval<0.05})

    # Save
    results = {
        "methodology": {
            "grid_sizes": {"IF":len(if_configs),"OCSVM":len(svm_configs),"LOF":len(lof_configs)},
            "all_equal": len(if_configs)==len(svm_configs)==len(lof_configs),
            "train": "%d mixed (sim=%d + hp_norm=%d)" % (len(train_normal),len(sim_train),len(hpn_train)),
            "features": "14 FEAT14 (identical for all)",
        },
        "best_params": best_params,
        "val_f1": {"IF":round(best_f1_if,4),"OCSVM":round(best_f1_svm,4),"LOF":round(best_f1_lof,4)},
        "test_A_average": avg,
        "test_A_phases": phase_results,
        "test_B_hp_only": hp_res,
        "mcnemar": mcn,
    }
    out = OUT + "/fair_comparison_v2_results.json"
    with open(out, "w") as f:
        json.dump(results, f, indent=2, default=str)
    print("\nSAVED:", out)

if __name__ == "__main__":
    main()

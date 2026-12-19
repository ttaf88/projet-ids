import joblib
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (ConfusionMatrixDisplay, classification_report,
                             f1_score)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

data = pd.read_excel("dataset.xlsx", sheet_name="donnees")
colonnes = ["delta_temps", "protocole", "taille", "port_tcp", "flags_tcp", "port_udp"]
NOMS = ["normal", "scan_ports", "syn_flood", "udp_flood", "force_brute_ssh"]

X, y = data[colonnes], data["categorie"]
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, stratify=y, random_state=42)

modeles = {
    "Arbre de decision": DecisionTreeClassifier(max_depth=8, random_state=42),
    "Random Forest": RandomForestClassifier(n_estimators=200, random_state=42),
    "Regression logistique": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000)),
}
cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

fig, axes = plt.subplots(1, 3, figsize=(16, 5))
resultats = []
rapports = {}
for ax, (nom, modele) in zip(axes, modeles.items()):
    scores_cv = cross_val_score(modele, X, y, cv=cv, scoring="f1_macro")
    modele.fit(X_train, y_train)
    pred = modele.predict(X_test)
    f1 = f1_score(y_test, pred, average="macro")
    resultats.append({"modele": nom, "f1_macro": f1,
                      "f1_macro_validation_croisee": scores_cv.mean(),
                      "ecart_type_cv": scores_cv.std()})
    rapports[nom] = classification_report(y_test, pred, target_names=NOMS, digits=3)
    ConfusionMatrixDisplay.from_predictions(
        y_test, pred, display_labels=NOMS, ax=ax, colorbar=False, xticks_rotation=45)
    ax.set_title(nom)

tableau = pd.DataFrame(resultats)
print(tableau.round(4).to_string(index=False))
print()
print(rapports["Random Forest"])
tableau.to_excel("resultats.xlsx", index=False)
fig.tight_layout()
fig.savefig("matrices_confusion.png", dpi=150)

foret = modeles["Random Forest"]
importances = pd.Series(foret.feature_importances_, index=colonnes).sort_values()
fig_imp, ax_imp = plt.subplots(figsize=(6, 4))
importances.plot.barh(ax=ax_imp)
ax_imp.set_title("Importance des variables (Random Forest)")
fig_imp.tight_layout()
fig_imp.savefig("importance_variables.png", dpi=150)

joblib.dump({"modele": foret, "colonnes": colonnes, "noms_categories": NOMS}, "model.pkl")
print("model.pkl enregistre (multi-categories)")

import joblib
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (ConfusionMatrixDisplay, RocCurveDisplay, accuracy_score,
                             f1_score, precision_score, recall_score)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

data = pd.read_excel("dataset.xlsx", sheet_name="donnees")

# Le TTL est écarté : nmap le fait varier, le modèle apprendrait l'outil.
colonnes = ["delta_temps", "protocole", "taille", "port_tcp", "flags_tcp", "port_udp"]
X, y = data[colonnes], data["label"]

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, stratify=y, random_state=42)

modeles = {
    "Arbre de decision": DecisionTreeClassifier(max_depth=5, random_state=42),
    "Random Forest": RandomForestClassifier(n_estimators=100, random_state=42),
    "Regression logistique": make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000)),
}

# Validation croisée : 5 découpages différents, pour vérifier que le score est stable
cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

fig, axes = plt.subplots(1, 3, figsize=(15, 4))
fig_roc, ax_roc = plt.subplots(figsize=(5, 5))
resultats = []
for ax, (nom, modele) in zip(axes, modeles.items()):
    scores_cv = cross_val_score(modele, X, y, cv=cv, scoring="f1")
    modele.fit(X_train, y_train)
    pred = modele.predict(X_test)
    resultats.append({"modele": nom,
                      "accuracy": accuracy_score(y_test, pred),
                      "precision": precision_score(y_test, pred),
                      "rappel": recall_score(y_test, pred),
                      "f1": f1_score(y_test, pred),
                      "f1_validation_croisee": scores_cv.mean(),
                      "ecart_type_cv": scores_cv.std()})
    ConfusionMatrixDisplay.from_predictions(
        y_test, pred, display_labels=["normal", "attaque"], ax=ax, colorbar=False)
    ax.set_title(nom)
    RocCurveDisplay.from_estimator(modele, X_test, y_test, ax=ax_roc, name=nom)

tableau = pd.DataFrame(resultats)
print(tableau.round(4).to_string(index=False))
tableau.to_excel("resultats.xlsx", index=False)
fig.tight_layout()
fig.savefig("matrices_confusion.png", dpi=150)
ax_roc.set_title("Courbes ROC")
fig_roc.tight_layout()
fig_roc.savefig("courbes_roc.png", dpi=150)

# Importance des variables (Random Forest)
foret = modeles["Random Forest"]
importances = pd.Series(foret.feature_importances_, index=colonnes).sort_values()
fig_imp, ax_imp = plt.subplots(figsize=(6, 4))
importances.plot.barh(ax=ax_imp)
ax_imp.set_title("Importance des variables (Random Forest)")
fig_imp.tight_layout()
fig_imp.savefig("importance_variables.png", dpi=150)
print(importances.sort_values(ascending=False).round(3).to_string())

joblib.dump({"modele": foret, "colonnes": colonnes}, "model.pkl")
print("model.pkl enregistre")

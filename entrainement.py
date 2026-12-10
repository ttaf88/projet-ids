import joblib
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (ConfusionMatrixDisplay, accuracy_score, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

data = pd.read_excel("dataset.xlsx", sheet_name="donnees")

# Le TTL est écarté : nmap le fait varier, le modèle apprendrait l'outil.
colonnes = ["delta_temps", "protocole", "taille", "port_tcp", "flags_tcp", "port_udp"]
X, y = data[colonnes], data["label"]

# 80 % entraînement, 20 % test, mêmes proportions de classes
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, stratify=y, random_state=42)

modeles = {
    "Arbre de decision": DecisionTreeClassifier(max_depth=5, random_state=42),
    "Random Forest": RandomForestClassifier(n_estimators=100, random_state=42),
    "Regression logistique": make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000)),
}

fig, axes = plt.subplots(1, 3, figsize=(15, 4))
resultats = []
for ax, (nom, modele) in zip(axes, modeles.items()):
    modele.fit(X_train, y_train)
    pred = modele.predict(X_test)
    resultats.append({"modele": nom,
                      "accuracy": accuracy_score(y_test, pred),
                      "precision": precision_score(y_test, pred),
                      "rappel": recall_score(y_test, pred),
                      "f1": f1_score(y_test, pred)})
    ConfusionMatrixDisplay.from_predictions(
        y_test, pred, display_labels=["normal", "attaque"], ax=ax, colorbar=False)
    ax.set_title(nom)

tableau = pd.DataFrame(resultats)
print(tableau.to_string(index=False))
tableau.to_excel("resultats.xlsx", index=False)
plt.tight_layout()
plt.savefig("matrices_confusion.png", dpi=150)

# Modèle sauvegardé pour Flask
joblib.dump({"modele": modeles["Random Forest"], "colonnes": colonnes}, "model.pkl")
print("model.pkl enregistre")

import joblib
import pandas as pd
from flask import Flask, render_template_string, request

app = Flask(__name__)
paquet = joblib.load("model.pkl")
modele, colonnes = paquet["modele"], paquet["colonnes"]

CHAMPS = {"delta_temps": "Delai depuis le paquet precedent (s)",
          "protocole": "Protocole (1=ICMP, 6=TCP, 17=UDP)",
          "taille": "Taille (octets)",
          "port_tcp": "Port TCP de destination",
          "flags_tcp": "Drapeaux TCP (2=SYN, 4=RST, 16=ACK, 24=PSH+ACK)",
          "port_udp": "Port UDP de destination"}

PAGE = """<!doctype html>
<html lang="fr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Detecteur d'intrusion</title>
<style>
body{font-family:system-ui,sans-serif;max-width:30rem;margin:2rem auto;padding:0 1rem;background:#eef3f6;color:#14232e}
label{display:block;margin-top:.8rem}
input,button{width:100%;box-sizing:border-box;padding:.6rem;font-size:1rem}
button{margin-top:1.2rem;background:#14557b;color:#fff;border:0}
.r{padding:1rem;color:#fff;font-size:1.2rem}.ok{background:#1d7a46}.ko{background:#b3261e}
</style>
<h1>Detecteur d'intrusion</h1>
{% if resultat %}<p class="r {{ classe }}">{{ resultat }}</p>{% endif %}
<form method="post">
{% for nom, texte in champs.items() %}
<label for="{{ nom }}">{{ texte }}</label>
<input id="{{ nom }}" name="{{ nom }}" type="number" step="any" min="0" required value="{{ valeurs.get(nom, '') }}">
{% endfor %}
<button>Analyser le paquet</button>
</form></html>"""


@app.route("/", methods=["GET", "POST"])
def accueil():
    resultat, classe, valeurs = None, "", request.form
    if request.method == "POST":
        ligne = pd.DataFrame([[float(valeurs[c]) for c in colonnes]], columns=colonnes)
        proba = modele.predict_proba(ligne)[0][1]
        if proba >= 0.5:
            resultat, classe = f"Attaque ({proba:.0%} de probabilite)", "ko"
        else:
            resultat, classe = f"Trafic normal ({1 - proba:.0%} de probabilite)", "ok"
    return render_template_string(PAGE, champs=CHAMPS, valeurs=valeurs,
                                  resultat=resultat, classe=classe)


if __name__ == "__main__":
    app.run(debug=False)

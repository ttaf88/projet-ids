import joblib
import pandas as pd
from flask import Flask, render_template_string, request

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 Mo maximum
paquet = joblib.load("model.pkl")
modele, colonnes = paquet["modele"], paquet["colonnes"]

CHAMPS = {"delta_temps": "Delai depuis le paquet precedent (s)",
          "protocole": "Protocole (1=ICMP, 6=TCP, 17=UDP)",
          "taille": "Taille (octets)",
          "port_tcp": "Port TCP de destination",
          "flags_tcp": "Drapeaux TCP (2=SYN, 4=RST, 16=ACK, 24=PSH+ACK)",
          "port_udp": "Port UDP de destination"}

# Noms des colonnes d'un export tshark -> noms utilises par le modele
TSHARK = {"frame.time_delta_displayed": "delta_temps", "ip.proto": "protocole",
          "frame.len": "taille", "tcp.dstport": "port_tcp",
          "tcp.flags": "flags_tcp", "udp.dstport": "port_udp"}

PAGE = """<!doctype html>
<html lang="fr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Detecteur d'intrusion</title>
<style>
body{font-family:system-ui,sans-serif;max-width:40rem;margin:2rem auto;padding:0 1rem;background:#eef3f6;color:#14232e}
h2{margin-top:2.2rem}
label{display:block;margin-top:.8rem}
input,button{width:100%;box-sizing:border-box;padding:.6rem;font-size:1rem}
button{margin-top:1.2rem;background:#14557b;color:#fff;border:0;cursor:pointer}
.r{padding:1rem;color:#fff;font-size:1.2rem}.ok{background:#1d7a46}.ko{background:#b3261e}
.bar{display:flex;height:2rem;margin:.6rem 0;background:#cfd8de}
.bar div{color:#fff;padding:.3rem .5rem;box-sizing:border-box;white-space:nowrap}
table{border-collapse:collapse;width:100%;background:#fff;font-size:.9rem}
th,td{border:1px solid #b8c4cc;padding:.3rem .5rem;text-align:right}
.att{color:#b3261e;font-weight:600}.err{background:#b3261e;color:#fff;padding:1rem}
</style>
<h1>Detecteur d'intrusion</h1>

<h2>1. Analyser un paquet</h2>
{% if resultat %}<p class="r {{ classe }}">{{ resultat }}</p>{% endif %}
<form method="post" action="/">
{% for nom, texte in champs.items() %}
<label for="{{ nom }}">{{ texte }}</label>
<input id="{{ nom }}" name="{{ nom }}" type="number" step="any" min="0" required value="{{ valeurs.get(nom, '') }}">
{% endfor %}
<button>Analyser le paquet</button>
</form>

<h2>2. Analyser un fichier CSV</h2>
<p>Export tshark (colonnes frame.time_delta_displayed, ip.proto, frame.len, tcp.dstport, tcp.flags, udp.dstport)
ou fichier avec les noms delta_temps, protocole, taille, port_tcp, flags_tcp, port_udp.</p>
{% if erreur %}<p class="err">{{ erreur }}</p>{% endif %}
<form method="post" action="/csv" enctype="multipart/form-data">
<input type="file" name="fichier" accept=".csv" required>
<button>Analyser le fichier</button>
</form>
{% if bilan %}
<h3>{{ bilan.nom }} : {{ bilan.total }} paquets analyses</h3>
<div class="bar">
<div class="ok" style="width:{{ bilan.pct_normal }}%"></div>
<div class="ko" style="width:{{ bilan.pct_attaque }}%"></div>
</div>
<p><b style="color:#1d7a46">{{ bilan.normal }} normaux</b> &middot; <b style="color:#b3261e">{{ bilan.attaques }} attaques</b></p>
{% if bilan.apercu %}
<p>Apercu des premiers paquets classes comme attaque :</p>
<table><tr>{% for c in bilan.colonnes %}<th>{{ c }}</th>{% endfor %}<th>proba attaque</th></tr>
{% for ligne in bilan.apercu %}<tr>{% for v in ligne[:-1] %}<td>{{ v }}</td>{% endfor %}<td class="att">{{ ligne[-1] }}</td></tr>{% endfor %}
</table>{% endif %}
{% endif %}
</html>"""


def rendre(**extra):
    contexte = dict(champs=CHAMPS, valeurs={}, resultat=None, classe="",
                    erreur=None, bilan=None)
    contexte.update(extra)
    return render_template_string(PAGE, **contexte)


def preparer(df):
    """Met un CSV (tshark ou noms du modele) au format attendu par le modele."""
    df = df.rename(columns=TSHARK)
    manquantes = [c for c in colonnes if c not in df.columns]
    if manquantes:
        raise ValueError("Colonnes manquantes : " + ", ".join(manquantes))
    df = df[colonnes].copy()
    # tshark ecrit les drapeaux en hexadecimal (0x0010) : conversion en entier
    df["flags_tcp"] = df["flags_tcp"].map(
        lambda v: int(v, 16) if isinstance(v, str) else v)
    return df.apply(pd.to_numeric, errors="coerce").fillna(0)


@app.route("/", methods=["GET", "POST"])
def accueil():
    if request.method == "GET":
        return rendre()
    valeurs = request.form
    ligne = pd.DataFrame([[float(valeurs[c]) for c in colonnes]], columns=colonnes)
    proba = modele.predict_proba(ligne)[0][1]
    if proba >= 0.5:
        resultat, classe = f"Attaque ({proba:.0%} de probabilite)", "ko"
    else:
        resultat, classe = f"Trafic normal ({1 - proba:.0%} de probabilite)", "ok"
    return render_template_string(PAGE, champs=CHAMPS, valeurs=valeurs, resultat=resultat,
                                  classe=classe, erreur=None, bilan=None)


@app.route("/csv", methods=["POST"])
def analyser_csv():
    fichier = request.files.get("fichier")
    try:
        df = preparer(pd.read_csv(fichier))
        if df.empty:
            raise ValueError("Le fichier est vide.")
    except Exception as e:
        return rendre(erreur=f"Fichier non lisible. {e}")
    proba = modele.predict_proba(df)[:, 1]
    df["proba"] = proba.round(3)
    attaques = df[df["proba"] >= 0.5]
    total = len(df)
    bilan = {"nom": fichier.filename, "total": total,
             "attaques": len(attaques), "normal": total - len(attaques),
             "pct_attaque": round(100 * len(attaques) / total),
             "pct_normal": 100 - round(100 * len(attaques) / total),
             "colonnes": colonnes,
             "apercu": attaques.head(10).values.tolist()}
    return render_template_string(PAGE, champs=CHAMPS, valeurs={}, resultat=None,
                                  classe="", erreur=None, bilan=bilan)


if __name__ == "__main__":
    app.run(debug=False)

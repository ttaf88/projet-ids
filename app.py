import joblib
import pandas as pd
from flask import Flask, render_template_string, request

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
paquet = joblib.load("model.pkl")
modele, colonnes, NOMS = paquet["modele"], paquet["colonnes"], paquet["noms_categories"]

AFFICHAGE = {"normal": "Normal", "scan_ports": "Scan de ports", "syn_flood": "SYN flood",
             "udp_flood": "UDP flood", "force_brute_ssh": "Force brute SSH"}
COULEURS = {"normal": "#1d7a46", "scan_ports": "#b36b00", "syn_flood": "#b3261e",
            "udp_flood": "#8c1ebf", "force_brute_ssh": "#1e4fb3"}

CHAMPS = {"delta_temps": "Delai depuis le paquet precedent (s)",
          "protocole": "Protocole (1=ICMP, 6=TCP, 17=UDP)",
          "taille": "Taille (octets)",
          "port_tcp": "Port TCP de destination",
          "flags_tcp": "Drapeaux TCP (2=SYN, 4=RST, 16=ACK, 24=PSH+ACK)",
          "port_udp": "Port UDP de destination"}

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
.r{padding:1rem;color:#fff;font-size:1.2rem;border-radius:4px}
.probas{margin-top:.6rem;font-size:.85rem;background:#fff;padding:.6rem;border-radius:4px}
.probas div{display:flex;justify-content:space-between;padding:.15rem 0}
.bar{display:flex;height:2.2rem;margin:.6rem 0;border-radius:4px;overflow:hidden}
.bar span{color:#fff;font-size:.8rem;display:flex;align-items:center;justify-content:center;white-space:nowrap}
.legende{display:flex;flex-wrap:wrap;gap:.8rem;font-size:.85rem;margin-top:.4rem}
.puce{display:inline-block;width:.8rem;height:.8rem;border-radius:2px;margin-right:.3rem;vertical-align:middle}
table{border-collapse:collapse;width:100%;background:#fff;font-size:.85rem;margin-top:.6rem}
th,td{border:1px solid #b8c4cc;padding:.3rem .5rem;text-align:right}
.err{background:#b3261e;color:#fff;padding:1rem;border-radius:4px}
</style>
<h1>Detecteur d'intrusion</h1>

<h2>1. Analyser un paquet</h2>
{% if resultat %}
<p class="r" style="background:{{ couleur }}">{{ resultat }}</p>
<div class="probas">
{% for nom, p in probas %}<div><span>{{ nom }}</span><span>{{ p }}%</span></div>{% endfor %}
</div>
{% endif %}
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
{% for nom, pct, n in bilan.repartition %}{% if n > 0 %}<span style="width:{{ pct }}%;background:{{ bilan.couleurs[nom] }}">{{ n }}</span>{% endif %}{% endfor %}
</div>
<div class="legende">
{% for nom, pct, n in bilan.repartition %}<span><i class="puce" style="background:{{ bilan.couleurs[nom] }}"></i>{{ nom }} : {{ n }}</span>{% endfor %}
</div>
{% if bilan.apercu %}
<p>Apercu des premiers paquets classes hors normal :</p>
<table><tr>{% for c in bilan.colonnes %}<th>{{ c }}</th>{% endfor %}<th>categorie</th></tr>
{% for ligne in bilan.apercu %}<tr>{% for v in ligne[:-1] %}<td>{{ v }}</td>{% endfor %}<td>{{ ligne[-1] }}</td></tr>{% endfor %}
</table>{% endif %}
{% endif %}
</html>"""


def rendre(**extra):
    contexte = dict(champs=CHAMPS, valeurs={}, resultat=None, couleur="",
                    probas=[], erreur=None, bilan=None)
    contexte.update(extra)
    return render_template_string(PAGE, **contexte)


def preparer(df):
    df = df.rename(columns=TSHARK)
    manquantes = [c for c in colonnes if c not in df.columns]
    if manquantes:
        raise ValueError("Colonnes manquantes : " + ", ".join(manquantes))
    df = df[colonnes].copy()
    df["flags_tcp"] = df["flags_tcp"].map(lambda v: int(v, 16) if isinstance(v, str) else v)
    return df.apply(pd.to_numeric, errors="coerce").fillna(0)


@app.route("/", methods=["GET", "POST"])
def accueil():
    if request.method == "GET":
        return rendre()
    valeurs = request.form
    ligne = pd.DataFrame([[float(valeurs[c]) for c in colonnes]], columns=colonnes)
    proba = modele.predict_proba(ligne)[0]
    i = proba.argmax()
    nom = NOMS[i]
    resultat = f"{AFFICHAGE[nom]} ({proba[i]:.0%} de probabilite)"
    probas = sorted([(AFFICHAGE[n], round(100 * p)) for n, p in zip(NOMS, proba)],
                    key=lambda t: -t[1])
    return rendre(valeurs=valeurs, resultat=resultat, couleur=COULEURS[nom], probas=probas)


@app.route("/csv", methods=["POST"])
def analyser_csv():
    fichier = request.files.get("fichier")
    try:
        df = preparer(pd.read_csv(fichier))
        if df.empty:
            raise ValueError("Le fichier est vide.")
    except Exception as e:
        return rendre(erreur=f"Fichier non lisible. {e}")
    pred = modele.predict(df)
    total = len(df)
    compte = pd.Series(pred).value_counts().reindex(range(len(NOMS)), fill_value=0)
    repartition = [(AFFICHAGE[NOMS[i]], round(100 * compte[i] / total), int(compte[i]))
                   for i in range(len(NOMS))]
    df["categorie"] = [AFFICHAGE[NOMS[p]] for p in pred]
    hors_normal = df[df["categorie"] != "Normal"]
    bilan = {"nom": fichier.filename, "total": total, "repartition": repartition,
             "couleurs": {AFFICHAGE[n]: COULEURS[n] for n in NOMS},
             "colonnes": colonnes, "apercu": hors_normal.head(10).values.tolist()}
    return rendre(bilan=bilan)


if __name__ == "__main__":
    app.run(debug=False)

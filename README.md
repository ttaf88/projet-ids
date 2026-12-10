# Détecteur d'intrusion par machine learning
Trafic capturé avec tshark sur 3 VM (10 000 paquets : normal, nmap, SYN flood).
Modèles comparés : arbre de décision, Random Forest, régression logistique.

![Matrices de confusion](matrices_confusion.png)

## Lancer
    pip install -r requirements.txt
    python app.py

## Limite
Scores proches de 100 % car le trafic est peu varié.

# Synthèse Technique : Dataset, Méthodologie & Validation ML (Uncloak)

## 1. Composition du Dataset Final

* **Dataset combiné :** `data/samples/uncloak_combined_dataset_v1.csv`, `3 254` fenêtres de flux (`Feature Schema v1`, 12 caractéristiques).
* **Répartition des classes :** `1 065` flux bénins (`label = 0`, `32,73 %`) et `2 189` flux C2 / Botnet (`label = 1`, `67,27 %`).
* **Diversité multi-sources :** `58` groupes indépendants, soit `53` groupes `source_id` du corpus historique CTU-MCFP / lab et `5` sessions du pilote Windows 11 (`B2-S1`, `B3`, `C1`, `C2`, `S1`).
* **Intégrité vérifiée :** `0` valeur manquante (`NaN`/`Inf`), variance non nulle sur les 12 features, `0` fenêtre IAT impossible sur le pilote, `75` tests unitaires et `25` tests dataset validés dans le dépôt.

| Source de Données | Rôle dans le Dataset | Volume / Captures |
| :--- | :--- | :--- |
| **Stratosphere IPS (CTU-MCFP) et historique lab** | Benchmark académique multi-hôtes et trafic bénin/C2 historique | `2 636` lignes, `53` groupes `source_id` |
| **Pilote dur Windows 11 (week-end)** | Télémétrie réelle Edge, Sysmon et campagnes C2 contrôlées | `618` fenêtres, `5` sessions, `3 430` bursts, `0,038` host-day bénin |
| **Captures Salah-Eddine** | Captures `.pcapng` de laboratoire intégrées au corpus historique | `13` groupes `salah_*`, 24 captures converties via `BurstAggregator` |

---

## 2. Pourquoi ce Choix Méthodologique ?

1. **Combiner l'ancien et le nouveau corpus :** le corpus historique apporte la diversité de captures et de destinations, le pilote Windows 11 apporte le trafic bénin moderne et les familles `rigid`, `anti_mad` et `uniform` avec Sliver et le harnais custom.
2. **Respect de la vie privée :** aucune capture de données personnelles, tout le trafic bénin local est généré en environnement isolé.
3. **Prévention du Shortcut Learning :** les variables liées à l'hôte (`proc_signed`, `proc_path_class`) sont neutralisées à zéro dans l'entraînement et l'inférence. Le modèle apprend uniquement le comportement réseau.
4. **Validation sans fuite de données :** `StratifiedGroupKFold(n_splits=5)` groupé par session ou `source_id`. Le découpage a été corrigé pour répartir les groupes sur les 5 folds sans fold vide ni classe absente.
5. **Sécurité de déploiement :** zéro fichier `pickle`/`.pkl` ou `joblib`. Le modèle de production est un JSON ouvert (`c2_model_v2.json`) de 400 arbres XGBoost évalués directement en Python/NumPy sans dépendance native.

---

## 3. Comparatif des Modèles (5 folds groupés, OOF)

| Modèle | ROC-AUC combiné | PR-AUC combiné | ROC-AUC pilote dur | PR-AUC pilote dur | Rappel @ 5 % FPR | Rappel pilote dur @ 5 % FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Régression Logistique (JSON) | `0,7223` | `0,8583` | `0,5530` | `0,3097` | `0,2243` | `0,0410` |
| Random Forest | `0,8173` | `0,9143` | `0,7637` | `0,5239` | `0,4477` | `0,2787` |
| HistGradientBoosting | `0,8465` | `0,9283` | `0,8898` | `0,8288` | `0,5925` | `0,7213` |
| **XGBoost (modèle retenu)** | **`0,8492`** | **`0,9306`** | **`0,9015`** | **`0,8590`** | **`0,6016`** | **`0,7623`** |

### Décision
* **XGBoost est le meilleur modèle unique** sur les métriques combinées et sur le sous-ensemble difficile Windows 11. Les fusions XGBoost + HistGradientBoosting n'apportent qu'un gain négligeable (`0,8506` ROC-AUC) pour deux fois plus d'artefacts et de chemins d'inférence, donc le runtime embarque un seul modèle XGBoost de 196 Ko.
* **Seuils opératoires OOF :** `HIGH` à `0,970872` (environ 5 % de faux positifs bénins) et `CRITICAL` à `0,983066` (environ 2,8 %). La politique agent par défaut utilise `alert = 0,970` et `block = 0,980`.
* **Rappel au seuil HIGH :** `0,6048` sur le corpus combiné et `0,7623` sur le pilote difficile. Le rappel au seuil CRITICAL est respectivement `0,5299` et `0,6803`.

### Limites honnêtes
* Les métriques combinées sont des estimations groupées intra-corpus. Le corpus historique contient des défauts de capture connus et le pilote dur reste limité à un hôte, cinq sessions, trois familles d'attaque et deux frameworks.
* Le contrat complet (au moins six hôtes, douze host-days, quatre frameworks et huit familles) n'est pas encore atteint. Les fichiers `dataset/COMBINED_MODEL_RESULTS.md` et `dataset/models/metrics_combined_v1.json` conservent tous les chiffres et cette limite.
* Le rôle restant de Salah-Eddine est limité à l'optimisation et à la mesure de la consommation RAM/CPU du binaire final.

🌐 **Langues** : [🇨🇳 简体中文（完整版）](README.md) · [🇺🇸 English (summary)](README.en.md) · [🇫🇷 Français (résumé)](README.fr.md)

---

<div align="center">

# 🛡️ TarsSecureGuard

### Un routeur pour l'ère de l'IA, avec la ceinture de sécurité soudée

<b>Décompresser et exécuter</b> · <b>Noyau de sécurité désactivable par personne</b> · <b>Zéro dépendance</b> · <b>Sept plateformes</b> · <b>Tout connecter</b>

</div>

> **Ceci est un résumé, pas une traduction complète.** Le README chinois fait
> foi — chaque revendication de capacité, chaque limite connue et la commande
> de vérification s'y trouvent. En cas de divergence, le chinois gagne.

## Ce que c'est

Une passerelle locale — un seul binaire, environ 10 Mo — placée entre vos
clients IA et tous les points d'accès aux modèles (GGUF local, LM Studio,
Ollama, 31 fournisseurs cloud), qui inspecte le trafic dans les deux sens.

## Ce qui est réellement inhabituel ici

1. **Densité du WAF** — traversal de chemin, injection de commandes, SQLi, XSS,
   injection de prompt, PII, UAs de scanners, sondes de chemins sensibles,
   injection d'en-tête Host, injection CRLF/NULL, request smuggling HTTP
   (CL+TE), corps surdimensionnés. Pré-filtrés par octets déclencheurs ASCII
   plus une regex fusionnée : le texte CJK pur saute la regex entièrement.
2. **Plus d'une couche** — un pipeline fantôme qui enregistre sans jamais
   bloquer, des routes pot de miel qui répondent avec de fausses données, et
   des re-scans de perturbation de décodage (URL/base64/HTML).
3. **Une chaîne d'audit vérifiable** — chaque entrée porte `prevHash + SHA-256`,
   découpée par jour, reprenable après redémarrage. Modifiez une ligne et la
   chaîne signale exactement quel index a cassé.
4. **Garde sémantique** — règles statiques de refus plus un petit modèle local
   pour la zone grise, échec fermé par conception.
5. **Tripwire sur le chemin du chat** — scan d'injection de prompt en entrée
   avant masquage PII, scan d'exfiltration en sortie avant que la réponse
   parte. Les deux sont câblés depuis v4.3.1.
6. **Shell agent restreint (v7)** — interface de commandes nommées pour les
   agents IA : pas de `os/exec`, pas de sous-processus ; la seule surface
   d'écriture est la base de connaissances long terme (niveau L1 fixe), tout
   est auditée et limitée en débit.
7. **Un binaire, plusieurs entrées** — HTTP, `/v1` compatible OpenAI,
   `/v1/messages` Anthropic, `/v1beta` Gemini, MCP stdio, CLI.
8. **Mesuré, pas prétendu** — environ **43 000 lignes de Go, 180 fichiers,
   140 routes, 476 fonctions de test**, et un `go.sum` vide (zéro dépendance
   tierce).

## Limites connues — à lire avant de faire confiance

| Revendication | Réalité |
|---|---|
| « Deux couches de WAF » | Une seule couche bloque (`waf.go`). Le pipeline fantôme enregistre et ne bloque jamais — par conception. |
| mTLS | Implémenté et câblé, mais **désactivé par défaut** ; nécessite `mtls.enabled` et un certificat serveur. |
| Jetons de miel | Implémentés dans `dynadef.go` et **câblés depuis v7** (injection HTML + détection requête). |
| Code expérimental | `crownext/` (agent mesh, serveur MCP, modélisation de menaces, coffre) est un **module Go séparé**, pas intégré au binaire principal. |

## Lancer

```bash
# macOS / Linux
./tars-secure-guard

# Windows
tars-secure-guard.exe
```

Ouvrez <http://127.0.0.1:18889>, définissez votre clé API au premier démarrage.

## coup de main bienvenu (sans aucune clé)

Le développement dépend actuellement d'agents IA pour la revue de code, les
tests et la chasse aux cas limites. Si vous pouvez en prêter un — ou signaler
des bugs, écrire des tests, ou traduire correctement ce README — voir la
section « 如果你愿意帮一把 » du README chinois.

## Docs

- README chinois complet : [README.md](README.md)
- Notes d'architecture : [`docs/`](docs/)
- Taxonomie Kingdom (33 nœuds) : [`kingdom/README.md`](kingdom/README.md)

## Licence

MIT. Voir [LICENSE](LICENSE).

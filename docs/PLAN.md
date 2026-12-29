# Plan de dezvoltare

## 1. Arhitectură

```
Drone simulate  <== UDP, 48 bytes ==>  Stație de sol
                                        main thread: socket, rutare, verificări pe roi
                                        worker 0..N: cripto, sesiune, detecție per dronă
```

- Pachet: 16 header (autentificat) + 16 payload criptat + 16 tag. Detalii în `protocol.md`.
- Criptografie: handshake Noise KK (chei statice X25519, 2 pachete pe direcție), apoi ChaCha20-Poly1305 pe fiecare pachet. Nu se folosesc semnături digitale.
- Comenzile sunt unicast, fără cheie de grup.
- Totul este simulare, fără hardware.

## 2. Orchestrator, agenți, skill-uri

Skill-urile conțin cunoștințele. Agenții sunt rolurile. Orchestratorul este un skill rulat în sesiunea principală.

| Agent | Model | Rol |
|---|---|---|
| (sesiunea principală) + `/orchestrate` | sonnet | împarte faza, deleagă, ține `STATUS.md` |
| `implementer` | sonnet | cod și teste |
| `test-runner` | haiku | build/test, raport scurt |
| `reviewer` | opus | review doar în citire la fazele critice |

| Fază | Conținut | Skill | Review |
|---|---|---|---|
| F0 | schelet proiect | - | nu |
| F1 | codec 48 bytes | protocol-codec | da |
| F2 | Noise KK, AEAD, anti-replay | crypto | da |
| F3 | UDP + simulator, un singur thread | protocol-codec | nu |
| F4 | worker threads + benchmark | workers | da |
| F5 | toleranță la erori | fault-tolerance | da |
| F6 | detecție GPS spoofing | spoofing | da |
| F7 | hardening | verify-phase | da |

Criteriile de acceptare sunt în `phases.md`. F3 este înaintea F4 ca să existe un sistem funcțional de referință înainte de paralelizare.

## 3. Economia de tokens

1. O fază pe sesiune, apoi `/clear`. Starea se păstrează în `STATUS.md`.
2. Fiecare brief listează fișierele de citit și de scris; nimeni nu explorează repo-ul.
3. Model ieftin pentru teste, model scump doar pentru review.
4. Rapoarte de maximum 10 linii, fără cod și loguri.
5. Un subagent pornește de la zero și costă tokens în plus. Merită pentru a izola output mare sau pentru un review independent, nu pentru modificări mici.
6. Fără agenți în paralel pe faze dependente.
7. Fișierele pentru agenți sunt în engleză (de regulă mai puțini tokens decât în română).
8. Măsoară cu `/context` și `/cost` după F1 și F2; dacă orchestrarea costă mai mult decât ajută, rulează fazele mici direct în sesiunea principală.

## 4. Utilizare

1. Instalează Node 24 LTS.
2. Deschide `claude` în folderul proiectului și alege modelul cu `/model sonnet`.
3. Rulează `/orchestrate F0`, verifică rezultatul, `/clear`, apoi `/orchestrate F1` și așa mai departe.
4. Rulează `npm start` pentru o simulare locală scurtă cu trei drone și chei temporare.
5. Importă API-urile din `src/index.ts`; importul nu pornește simularea.
6. Diagrama componentelor și fluxul de comunicație sunt în [architecture.md](./architecture.md).

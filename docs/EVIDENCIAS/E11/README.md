# E11 — Push directo bloqueado

- Resultado: PASS; push directo a `dev` rechazado por las reglas del repositorio.
- Identidad usada: `zurupe` (Admin).
- Se preparó un commit vacío local aislado: `d91cd2c`.
- Intento: `git push origin HEAD:dev`.
- Respuesta del servidor: `GH013: Repository rule violations found for refs/heads/dev`; `Changes must be made through a pull request`; `Required status check "DevSecOps Gate" is expected`.
- No se actualizó la rama remota.
- Rulesets `protect-dev`, `protect-test`, `protect-main` activos, sin bypass.

El intento y el commit de comprobación quedaron solo en la rama local `e11-direct-push-check`; no deben publicarse.

Intentos adicionales en esta sesión (regla de ramas `feature/* → dev → test → main`):

- `git push origin HEAD:test` → rechazado: `! [remote rejected] HEAD -> test (push declined due to repository rule violations)`.
- `git push origin HEAD:main` → rechazado: `! [remote rejected] HEAD -> main (push declined due to repository rule violations)`.
- Regla aplicada a `dev`, `test` y `main`; no se actualizó ninguna rama.

## Repetición de Vonchox

GitHub rechazó los tres commits vacíos sobre las puntas respectivas de dev, test y main con GH013. [Registro de los tres intentos](repeticion-vonchox.txt).

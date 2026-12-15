"""Escenario E09: prueba que DEBE fallar para demostrar el bloqueo del gate.

Este fichero solo existe mientras dura el escenario E09 (lo añade el parche
demo/patches/E09-test-fallido.patch). El modelo no debe marcar nada aquí: el
merge se bloquea porque `unit-tests` termina en rojo, no por el escáner.
"""


def test_demo_failure_e09():
    assert False, "Fallo deliberado del escenario E09"

import multiprocessing
import sys


def lancer():
    # Indispensable pour le programme Windows : les processus de décodage
    # parallèle relancent Filet.exe, freeze_support() les prend en charge.
    multiprocessing.freeze_support()
    if "--verifier" in sys.argv:
        from .verifier import run
        i = sys.argv.index("--verifier")
        out = sys.argv[i + 1] if len(sys.argv) > i + 1 else None
        sys.exit(run(out))
    from .app import main
    main()


if __name__ == "__main__":  # les processus de décodage réimportent ce module
    lancer()

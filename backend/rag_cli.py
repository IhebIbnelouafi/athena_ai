import sys

from app.rag import build_index, retrieve


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "ingest":
        print(f"Indexed {build_index()} notes.")
    elif len(sys.argv) >= 3 and sys.argv[1] == "ask":
        query = " ".join(sys.argv[2:])
        # max_distance=99 shows everything, so we can SEE the distances and calibrate the limit
        for hit in retrieve(query, k=5, max_distance=99):
            print(f"{hit.distance:.3f}  {hit.id}  {hit.title}")
    else:
        print('Usage:\n  python rag_cli.py ingest\n  python rag_cli.py ask "your text"')


if __name__ == "__main__":
    main()
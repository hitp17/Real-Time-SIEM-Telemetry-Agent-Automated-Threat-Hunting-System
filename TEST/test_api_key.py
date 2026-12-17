from server.security.api_key import generate_api_key
from server.security.api_key import hash_api_key
from server.security.api_key import verify_api_key


def main():

    api_key = generate_api_key()

    print("Generated API key:")
    print(api_key)

    hashed = hash_api_key(api_key)

    print("\nStored hash:")
    print(hashed)

    print("\nCorrect key:")
    print(
        verify_api_key(
            api_key,
            hashed
        )
    )

    print("\nIncorrect key:")
    print(
        verify_api_key(
            "wrong-api-key",
            hashed
        )
    )


if __name__ == "__main__":
    main()
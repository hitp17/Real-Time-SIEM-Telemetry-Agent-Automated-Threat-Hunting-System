from agent.system_info.collector import SystemInfoCollector


def main():

    print("=" * 60)
    print("SYSTEM INFORMATION TEST")
    print("=" * 60)

    system_info = SystemInfoCollector.collect()

    for key, value in system_info.items():

        print(
            f"{key:15}: {value}"
        )

    print("=" * 60)


if __name__ == "__main__":
    main()
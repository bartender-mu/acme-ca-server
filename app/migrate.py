import asyncio

import db.migrations

import db


async def main():
    await db.connect()
    try:
        await db.migrations.run()
    finally:
        await db.disconnect()


if __name__ == '__main__':
    asyncio.run(main())

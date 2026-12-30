from datetime import datetime
from uuid import UUID

from psycopg import AsyncConnection
from psycopg.rows import class_row
from psycopg.types.json import Jsonb

from app.auth.schemas import UserRecord


async def get_user_by_identity(
    conn: AsyncConnection,
    provider: str,
    provider_user_id: str,
) -> UserRecord | None:
    async with conn.cursor(row_factory=class_row(UserRecord)) as cursor:
        await cursor.execute(
            """
            SELECT u.id, u.username, u.email
            FROM users AS u
            JOIN user_identities AS ui ON u.id = ui.user_id
            WHERE ui.provider = %s
                AND ui.provider_user_id = %s
            """,
            (provider, provider_user_id),
        )

        return await cursor.fetchone()


async def email_exists(conn: AsyncConnection, email: str) -> bool:
    async with conn.cursor() as cursor:
        await cursor.execute(
            """
            SELECT EXISTS (
                SELECT 1
                FROM users
                WHERE LOWER(email) = LOWER(%s)
            );
            """,
            (email,),
        )

        row = await cursor.fetchone()
        return row[0]


async def create_user(
    conn: AsyncConnection,
    username: str,
    email: str | None = None,
) -> UserRecord:
    async with conn.cursor(row_factory=class_row(UserRecord)) as cursor:
        await cursor.execute(
            """
            INSERT INTO users (username, email)
            VALUES (%s, %s)
            RETURNING id, username, email;
            """,
            (username, email),
        )

        user = await cursor.fetchone()

        if user is None:
            raise RuntimeError("Failed to create user")

        return user


async def create_user_identity(
    conn: AsyncConnection,
    user_id: UUID,
    provider: str,
    provider_user_id: str,
) -> None:
    async with conn.cursor() as cursor:
        await cursor.execute(
            """
            INSERT INTO user_identities (
                user_id, provider, provider_user_id
            )
            VALUES (%s, %s, %s);
            """,
            (user_id, provider, provider_user_id),
        )


async def create_session(
    conn: AsyncConnection,
    user_id: UUID,
    token_hash: str,
    expires_at: datetime,
) -> None:
    async with conn.cursor() as cursor:
        await cursor.execute(
            """
                INSERT INTO sessions (
                    user_id, token_hash, expires_at
                )
                VALUES (%s, %s, %s);
                """,
            (user_id, token_hash, expires_at),
        )


async def get_session_by_token_hash(
    conn: AsyncConnection, token_hash: str
) -> UUID | None:
    async with conn.cursor() as cursor:
        await cursor.execute(
            """
            SELECT user_id from sessions WHERE token_hash = %s AND expires_at > NOW()
    
            """,
            (token_hash,),
        )
        return await cursor.fetchone()


async def delete_session(conn: AsyncConnection, token_hash: str) -> None:
    async with conn.cursor() as cursor:
        await cursor.execute(
            """
                DELETE FROM sessions WHERE token_hash = %s 
        
                """,
            (token_hash,),
        )


async def delete_expired_sessions(conn: AsyncConnection) -> None:
    async with conn.cursor() as cursor:
        await cursor.execute(
            """
                   DELETE FROM sessions WHERE expires_at <= NOW() 
           
                   """,
        )


async def create_product_event(
    conn: AsyncConnection,
    user_id: UUID,
    event_name: str,
    properties: dict | None = None,
) -> None:
    async with conn.cursor() as cursor:
        await cursor.execute(
            """
            INSERT INTO product_events (user_id, event_name, properties)
            VALUES (%s, %s, %s)
            """,
            (
                user_id,
                event_name,
                Jsonb(properties) if properties is not None else None,
            ),
        )

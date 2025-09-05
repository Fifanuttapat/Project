import { prisma } from './prisma.js';

async function isMatched(viewerUserId, candidateUserId) {
  return false;
}

export async function getFeed(viewerUserId, { limit = 50, offset = 0 } = {}) {
  const viewer = await prisma.user.findUnique({
    where: { id: viewerUserId },
    include: { settings: true, owner: { select: { lat: true, lon: true } } },
  });
  if (!viewer?.owner?.lat || !viewer?.owner?.lon) {
    return { items: [], nextOffset: null };
  }

  const viewerLat = viewer.owner.lat;
  const viewerLon = viewer.owner.lon;
  const maxKm = viewer.settings?.maxDistanceKm ?? 50;

  const rows = await prisma.$queryRaw`
    WITH base AS (
      SELECT
        o."id"                 AS "ownerId",
        o."userId"             AS "userId",
        o."displayName",
        o."bio",
        o."lat",
        o."lon",
        s."profileVisibility",
        s."discoverable",
        s."shareApproxLocation",
        s."locationFuzzMeters",
        ST_Distance(
          o."geo",
          ST_SetSRID(ST_MakePoint(${viewerLon}, ${viewerLat}), 4326)::geography
        ) / 1000.0             AS "distanceKm"
      FROM "Owner" o
      JOIN "User" u ON u."id" = o."userId" AND u."status" = 'ACTIVE'::"UserStatus"
      JOIN "UserSettings" s ON s."userId" = u."id"
      WHERE
        o."userId" <> ${viewerUserId}
        AND s."discoverable" = true
        AND s."profileVisibility" <> 'NOBODY'::"Visibility"
        AND o."geo" IS NOT NULL
        AND ST_DWithin(
          o."geo",
          ST_SetSRID(ST_MakePoint(${viewerLon}, ${viewerLat}), 4326)::geography,
          ${maxKm * 1000}
        )
    )
    SELECT *
    FROM base
    ORDER BY "distanceKm" ASC, "ownerId" ASC
    OFFSET ${offset}
    LIMIT ${limit};
  `;

  const items = [];
  for (const r of rows) {
    if (r.profileVisibility === 'MATCHES') {
      const ok = await isMatched(viewerUserId, r.userId);
      if (!ok) continue;
    }
    items.push({
      ownerId: r.ownerId,
      userId: r.userId,
      displayName: r.displayName,
      bio: r.bio,
      lat: r.shareApproxLocation ? r.lat : null,
      lon: r.shareApproxLocation ? r.lon : null,
      distanceKm: r.shareApproxLocation && r.distanceKm != null ? Number(Number(r.distanceKm).toFixed(2)) : null,
    });
  }

  const nextOffset = rows.length === limit ? offset + limit : null;
  return { items, nextOffset };
}

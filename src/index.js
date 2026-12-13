/********************************************************************************
 * Copyright (C) 2023 CoCreate and Contributors.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 ********************************************************************************/

import { createHash } from "node:crypto";

let server;

export function init(context) {
    server = context;
    return { request };
}

async function readRecords(request) {
    if (!server?.db?.execute) throw new Error("Authorization requires DB initialization");

    const response = await server.db.execute(request);
    const error = Array.isArray(response?.error)
        ? response.error.join("; ")
        : response?.error;

    if (response?.success === false || error || !Array.isArray(response?.object)) {
        throw new Error(error || "Unable to read authorization records");
    }

    return response.object;
}

async function readKeys(data, userId) {
    const { organizationId, host } = data;
    const query = [{ default: true, type: "apiKey", status: "active" }];
    const apiKeyHash = data.apiKey
        ? createHash("sha256").update(data.apiKey).digest("hex")
        : null;

    // An explicit API key is its own principal, even when the socket also has
    // a signed-in user session.
    if (data.apiKey) {
        query.push({ apiKey: data.apiKey, type: "apiKey", status: "active" });
        query.push({ apiKeyHash, type: "apiKey", status: "active" });
    } else if (userId) {
        query.push({ userId, type: "user", status: "active" });
    }

    const request = {
        execute: "db.object.read",
        organizationId,
        host,
        array: "keys"
    };
    const keys = await readRecords({
        ...request,
        filter: { limit: 0, query: { $or: query } }
    });

    const defaults = keys.filter(key =>
        key?.default === true && key.type === "apiKey" && key.status === "active"
    );
    if (defaults.length > 1) throw new Error("Multiple default authorization keys");

    const ordered = [];
    if (defaults.length) ordered.push(defaults[0]);

    if (data.apiKey) {
        const apiKey = keys.find(key =>
            key?.type === "apiKey" && key.status === "active" &&
            (key.apiKey === data.apiKey || key.apiKeyHash === apiKeyHash)
        );
        if (apiKey) ordered.push(apiKey);
    } else if (userId) {
        const user = keys.find(key =>
            String(key?.userId) === String(userId) && key.type === "user" && key.status === "active"
        );
        if (user) {
            ordered.push(user);

            if (Array.isArray(user.roles) && user.roles.length) {
                const roleIds = user.roles.filter(id => typeof id === "string" && id);
                if (roleIds.length) {
                    const roles = await readRecords({
                        ...request,
                        filter: {
                            limit: 0,
                            query: {
                                uuid: { $in: roleIds },
                                type: "role",
                                status: "active"
                            }
                        }
                    });

                    for (const roleId of user.roles) {
                        const role = roles.find(record =>
                            record?.uuid === roleId && record.type === "role" && record.status === "active"
                        );
                        if (role) ordered.push(role);
                    }
                }
            }
        }
    }

    return ordered;
}

/**
 * Loads applicable records and evaluates their ASTs in order. Boolean results
 * grant additively; Evaluate may also mutate the shared payload.
 */
export async function request(data) {
    if (!data || typeof data !== "object" || Array.isArray(data)) {
        throw new TypeError("Authorization payload must be an object");
    }

    if (!data.organizationId) throw new Error("organizationId is required");
    if (typeof server?.evaluate !== "function") throw new Error("Authorization requires Evaluate initialization");

    const keys = await readKeys(data, data.userId);
    let authorized = false;
    for (const key of keys) {
        if (key.authorize === undefined) continue;
        const result = await server.evaluate({ executeAST: key.authorize, payload: data });
        if (result === true) authorized = true;
    }

    return authorized;
}

export default { init, request };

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
    return { check, request };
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
    const query = [{ default: true, type: "key", status: "active" }];
    const apiKeyHash = data.apikey
        ? createHash("sha256").update(data.apikey).digest("hex")
        : null;

    // An explicit API key is its own principal, even when the socket also has
    // a signed-in user session.
    if (data.apikey) {
        query.push({ key: data.apikey, type: "key", status: "active" });
        query.push({ api_key_hash: apiKeyHash, type: "key", status: "active" });
    } else if (userId) {
        query.push({ uuid: userId, type: "user", status: "active" });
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
        key?.default === true && key.type === "key" && key.status === "active"
    );
    if (defaults.length > 1) throw new Error("Multiple default authorization keys");

    const ordered = [];
    if (defaults.length) ordered.push(defaults[0]);

    if (data.apikey) {
        const apiKey = keys.find(key =>
            key?.type === "key" && key.status === "active" &&
            (key.key === data.apikey || key.api_key_hash === apiKeyHash)
        );
        if (apiKey) ordered.push(apiKey);
    } else if (userId) {
        const user = keys.find(key =>
            key?.uuid === userId && key.type === "user" && key.status === "active"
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

async function scopeMatches(record, data) {
    if (record.organizationId && record.organizationId !== data.organizationId) {
        const organization = await server?.db?.getOrganization?.({ uuid: data.organizationId });
        if (organization?.uuid !== data.organizationId || organization._id !== record.organizationId) {
            return false;
        }
    }

    if (record.managedOrganization && record.managedOrganization !== data.managedOrganization) {
        return false;
    }

    if (Array.isArray(record.host) && record.host.length > 0 &&
        !record.host.includes(data.host) && !record.host.includes("*")) {
        return false;
    }

    return true;
}

/**
 * Evaluates the default policy, then the authenticated principal, then its roles
 * in the order stored on the user record. The API-key path is standalone.
 */
export async function check(data, trustedUserId) {
    if (!data || typeof data !== "object" || Array.isArray(data)) {
        throw new TypeError("Authorization payload must be an object");
    }

    data.authorize = false;
    try {
        if (!data.organizationId) throw new Error("organizationId is required");
        if (typeof server?.evaluate !== "function") throw new Error("Authorization requires Evaluate initialization");

        const userId = trustedUserId !== undefined ? trustedUserId : data.userId;
        const keys = await readKeys(data, userId);
        const evaluationPayload = { ...data, authorize: false };
        if (userId && !data.apikey) evaluationPayload.userId = userId;
        else delete evaluationPayload.userId;

        for (const key of keys) {
            if (!await scopeMatches(key, data)) return data;
            if (key.authorize === undefined) continue;
            await server.evaluate({ executeAST: key.authorize, payload: evaluationPayload });
        }

        data.authorize = evaluationPayload.authorize === true;
        return data;
    } catch (error) {
        data.authorize = false;
        throw error;
    }
}

/**
 * Authorizes an external operation and returns its sanitized execution envelope.
 *
 * @param {object} data - Server-scoped request envelope, including any API key.
 * @param {string} [userId] - Authenticated user identity supplied by the caller.
 * @returns {Promise<object>} Authorized envelope with the transport API key removed.
 * @throws {Error} AUTHORIZATION_DENIED when permission or scope validation fails.
 */
export async function request(data, userId) {
    const fields = ["organizationId", "host", "managedOrganization", "execute", "method", "array"];
    const expected = Object.fromEntries(fields.map(field => [field, data[field]]));
    const checked = await (this?.check || check)(data, userId);

    if (checked.authorize !== true || fields.some(field => checked[field] !== expected[field])) {
        throw Object.assign(new Error("Operation is not authorized."), { code: "AUTHORIZATION_DENIED" });
    }

    const result = { ...checked };
    delete result.authorize;
    delete result.apikey;
    return result;
}

export default { init, check, request };

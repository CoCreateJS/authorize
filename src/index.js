/********************************************************************************
 * Copyright (C) 2023 CoCreate and Contributors.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 ********************************************************************************/

import { getValueFromObject, dotNotationToObject, documentSelector } from "@cocreate/utils";
import { createHash } from "node:crypto";

let db;

export function init(server) {
    db = server.db;
    return { check, request };
}

/**
 * Safely converts flexible representations of booleans ("true", "false", 1, 0, "1", "0")
 * into strict boolean values. Returns undefined for non-boolean strings or non-binary numbers.
 *
 * @param {any} value - Value to evaluate.
 * @returns {boolean|undefined} Explicit boolean or undefined if not a boolean literal.
 * @private
 * @environment server
 */
function parseBoolean(value) {
    if (typeof value === "boolean") return value;
    if (typeof value === "number") {
        if (value === 1) return true;
        if (value === 0) return false;
        return undefined;
    }
    if (typeof value === "string") {
        const normalized = value.trim().toLowerCase();
        if (normalized === "true" || normalized === "1") return true;
        if (normalized === "false" || normalized === "0") return false;
    }
    return undefined;
}

async function readRecords(request) {
    const response = await db.execute(request);
    const error = Array.isArray(response?.error) ? response.error.join("; ") : response?.error;
    if (response?.success === false || error || !Array.isArray(response?.object)) {
        throw new Error(error || "Unable to read authorization records");
    }
    return response.object;
}

/**
 * Reads authorization details for a given key and organization.
 * Merges default permissions, key-specific permissions, and associated roles.
 *
 * @param {string} key - The authorization key (e.g., user ID or API key).
 * @param {object} data - Request details containing organizationId and host.
 * @returns {Promise<object>}
 * @private
 * @environment server
 */
async function readAuthorization(key, data, credentialType) {
    try {
        const { organizationId, host } = data;
        if (!db?.execute) return { error: "Authorization requires DB initialization" };
        const apiKeyHash = key ? createHash("sha256").update(key).digest("hex") : null;

        const request = {
            execute: "db.object.read",
            host,
            array: "keys",
            organizationId,
            filter: {
                limit: 0,
                query: {
                    $or: key
                        ? [
                            { default: true },
                            { key },
                            { api_key_hash: apiKeyHash },
                            ...(credentialType === "userId" ? [{ uuid: key, type: "user" }] : []),
                            { default: "true" },
                            { default: 1 }
                        ]
                        : [{ default: true }, { default: "true" }, { default: 1 }]
                }
            }
        };

        const keys = await readRecords(request);

        if (keys.length) {
            const objs = structuredClone(keys);
            const defaultDocs = objs.filter((o) => o && parseBoolean(o.default) === true);
            const keyDocByUuid = credentialType === "userId"
                ? objs.find((o) => o && o.uuid === key && o.type === "user")
                : undefined;
            const keyDocByKey = key ? objs.find((o) => o && o.key === key) : undefined;
            const keyDocByHash = key && !keyDocByKey
                ? objs.find((o) => o && o.api_key_hash === apiKeyHash)
                : undefined;
            const keyDoc = keyDocByUuid || keyDocByKey || keyDocByHash;

            // Preserve the existing override order: configured defaults overlay
            // the supplied key. Every matching default participates in the merge.
            let authorization = dotNotationToObject(keyDoc || {}, {});
            for (const defaultDoc of defaultDocs) {
                authorization = dotNotationToObject(defaultDoc, authorization);
            }

            // Include roles from every default as well as the supplied key.
            const defaultRoles = defaultDocs.flatMap((doc) => doc.roles || []);
            const keyRoles = (keyDoc && keyDoc.roles) || [];
            authorization.roles = Array.from(new Set([...defaultRoles, ...keyRoles]));

            if (!authorization.arrays) authorization.arrays = {};

            // Fetch and merge role permissions if roles exist
            if (authorization.roles.length) {
                const role_ids = authorization.roles
                    .filter(id => typeof id === 'string' && id)
                    .map(documentSelector);

                if (role_ids.length > 0) {
                    const { filter, ...roleRequest } = request;
                    const roles = await readRecords({ ...roleRequest, object: role_ids });
                    for (const role of roles) {
                        authorization = dotNotationToObject(authorization, structuredClone(role));
                    }
                }
            }

            return authorization;
        }

        return {};
    } catch (error) {
        console.error("authorization Error", error);
        return { error };
    }
}

/**
 * Validates authorization using userId first, falling back to apikey.
 * Automatically restores original query filters if present from a previous pass.
 *
 * @param {object} data - Request details including apikey and organizationId.
 * @param {string} userId - The user ID for validation.
 * @returns {Promise<object|boolean>}
 * @public
 * @environment server
 */
export async function check(data, userId) {
    // Automatically restore original filter if present from a previous pass
    if (data && data.filter && data.filter.original !== undefined) {
        restoreFilter(data);
    }

    let authorization = false;

    if (userId) {
        authorization = await checkAuthorization({ key: userId, data, userId, credentialType: "userId" });
    }

    if (!authorization || authorization.error) {
        authorization = await checkAuthorization({
            key: data.apikey,
            data,
            userId,
            credentialType: data.apikey ? "api-key" : "default"
        });
    }

    return authorization;
}

/**
 * Validates whether a key is authorized to perform the operation specified in `data`.
 *
 * @param {object} params
 * @param {string} params.key - Key used for authorization (user ID or API key).
 * @param {object} params.data - Request details.
 * @returns {Promise<object|boolean>}
 * @private
 * @environment server
 */
async function checkAuthorization({ key, data, userId, credentialType }) {
    if (!data.organizationId) return { error: "organizationId is required" };
    const execute = data?.execute;
    if (typeof execute !== "string" || !execute) return { error: "execute is required" };

    const authorized = await readAuthorization(key, data, credentialType);

    if (!authorized || authorized.error) return authorized;

    // Verify organization ID scoping
    if (authorized.organizationId && authorized.organizationId !== data.organizationId) {
        const organization = await db?.getOrganization({ uuid: data.organizationId });
        if (organization?.uuid !== data.organizationId || organization._id !== authorized.organizationId) {
            return false;
        }
    }

    // A managed key may act only for its assigned tenant, within platform scope.
    if (authorized.managedOrganization && authorized.managedOrganization !== data.managedOrganization) {
        return false;
    }

    // Validate host restriction list
    if (Array.isArray(authorized.host) && authorized.host.length > 0) {
        const isAllowedHost =
            authorized.host.includes(data.host) || authorized.host.includes("*");
        if (!isAllowedHost) return false;
    }

    // Direct bypass for admins (handles true, "true", 1, "1")
    if (parseBoolean(authorized.admin) === true) {
        return true;
    }

    const permissions = authorized.authorize;
    if (!permissions) {
        return { error: "Authorization does not define authorize permissions" };
    }

    const executeParts = execute.split(".");
    const directApi = executeParts[0] === "api" && data.method !== undefined;
    const authorizationPath = directApi
        ? ["api", executeParts[1], "$direct", ...executeParts.slice(2)].join(".")
        : execute;
    const status = await checkAuthorize(data, permissions, authorizationPath, userId, directApi ? 3 : 1);
    if (!status) return false;

    return { authorized: data };
}

/**
 * Matches the requested authorize path against permission rules using hierarchical dot notation.
 * Cascades down specific action hierarchies automatically (e.g. stripe.customers.subscriptions.delete
 * -> stripe.customers.subscriptions -> stripe.customers -> stripe -> *).
 *
 * @param {object} data - Request data.
 * @param {object} authorized - The key's authorize permissions tree.
 * @param {string} executePath - Operation path (e.g. "stripe.customers.post" or "db.object.read").
 * @returns {Promise<boolean>}
 * @private
 * @environment server
 */
async function checkAuthorize(data, authorized, executePath, userId, minimumDepth = 1) {
    if (!authorized || typeof authorized !== "object") return false;

    // 1. Direct match on exact path (handles both flat dot-notated keys and deep object paths)
    const directMatch = getValueFromObject(authorized, executePath) ?? authorized[executePath];
    if (directMatch !== undefined) {
        return await checkAuthorizeMatch(data, directMatch, executePath, userId, executePath);
    }

    // 2. Cascading match up dot-notation hierarchy (e.g. "stripe.customers.post" -> "stripe.customers" -> "stripe")
    if (executePath.includes(".")) {
        const parts = executePath.split(".");
        while (parts.length > minimumDepth) {
            parts.pop();
            const parentPath = parts.join(".");
            const parentMatch = getValueFromObject(authorized, parentPath) ?? authorized[parentPath];
            if (parentMatch !== undefined) {
                return await checkAuthorizeMatch(data, parentMatch, parentPath, userId, executePath);
            }
        }
    }

    // 3. Fallback to global wildcard "*"
    if (authorized["*"] !== undefined) {
        return await checkAuthorizeMatch(data, authorized["*"], "*", userId);
    }

    return false;
}

/**
 * Evaluates authorization rules and applies field-level sanitization when $keys rules exist.
 *
 * @param {object} data - Input payload.
 * @param {boolean|string|number|object|Array} authorized - Permission rule definition.
 * @param {string} match - Current operation path match key.
 * @returns {Promise<boolean>}
 * @private
 * @environment server
 */
async function checkAuthorizeMatch(data, authorized, matchedPath, userId, operationPath = data.execute) {
    // Evaluate explicit boolean/numeric/string booleans first
    const boolVal = parseBoolean(authorized);
    if (boolVal !== undefined) {
        return boolVal;
    }

    // String permission rule match
    if (typeof authorized === "string") {
        return authorized === matchedPath;
    }

    let status = false;
    const operation = operationPath;
    const remainingPath = operation.startsWith(matchedPath + ".")
        ? operation.slice(matchedPath.length + 1)
        : "";

    const rawKeys = [];
    const [namespace, root] = operation.split(".");
    const type = namespace === "db" ? root : namespace === "api" ? root : namespace;

    if (Array.isArray(authorized)) {
        for (const rule of authorized) {
            const ruleStatus = await checkAuthorizeMatch(data, rule, remainingPath || matchedPath, userId, operationPath);
            if (ruleStatus === true) status = true;
        }
    } else if (typeof authorized === "object" && authorized !== null) {
        for (const key of Object.keys(authorized)) {
            if (key.startsWith("$")) {
                if (["$storage", "$database", "$array", "$index", "$endpoint"].includes(key)) {
                    const opStatus = await checkAuthorizeOperators(data, key, authorized[key], userId);
                    if (typeof opStatus === "boolean") status = opStatus;
                } else if (key === "$keys") {
                    if (data[type]) {
                        rawKeys.push(authorized[key]);
                    }
                } else {
                    const filterStatus = applyFilter(data, authorized[key], key, userId);
                    if (filterStatus) status = true;
                }
            }
        }
    }

    // Process field sanitization if $keys definitions were encountered
    if (rawKeys.length > 0) {
        const { inclusion, exclusion } = parsePermissions(rawKeys);
        if (inclusion || exclusion) {
            if (data[type]) {
                data[type] = sanitizeData(data[type], inclusion, exclusion);
                status = true;
            }
        }
    }

    // Check nested fallback matches (* or exact remaining path)
    if (remainingPath && !status && typeof authorized === "object" && authorized !== null) {
        if (authorized[remainingPath] !== undefined) {
            status = await checkAuthorizeMatch(data, authorized[remainingPath], remainingPath, userId, operationPath);
        } else if (authorized["*"] !== undefined) {
            status = await checkAuthorizeMatch(data, authorized["*"], remainingPath, userId, operationPath);
        }
    }

    return status;
}

/**
 * Dynamic operator evaluation ($storage, $database, $array, $index, $endpoint).
 * @private
 * @environment server
 */
async function checkAuthorizeOperators(data, key, authorization, userId) {
    try {
        if (authorization === "$userId") {
            authorization = userId;
            if (!authorization) return false;
        }

        if (key.startsWith("$")) {
            const type = key.substring(1);

            let value = data[type];
            if (type === "endpoint" && value === undefined && data.execute?.startsWith("api.")) {
                const [, , ...segments] = data.execute.split(".");
                value = data.method !== undefined ? segments.join("/") : segments.join(".");
            }
            if (value === undefined || value === null || value === "") return undefined;

            if (typeof value === "string") {
                return checkAuthorizationData(data, authorization, value, userId);
            }

            if (Array.isArray(value)) {
                if (!value.length) return undefined;

                let allAuthorized = true;
                for (let i = 0; i < value.length; i++) {
                    const itemData = typeof value[i] === "object" && value[i] !== null
                        ? value[i].name
                        : value[i];

                    const authResult = checkAuthorizationData(data, authorization, itemData, userId);
                    if (authResult === false) return false;
                    if (authResult === undefined) allAuthorized = undefined;
                }
                return allAuthorized;
            }

            if (typeof value === "object" && value !== null) {
                return checkAuthorizationData(data, authorization, value.name, userId);
            }
        }

        return undefined;
    } catch (e) {
        console.error("Operator Check Error:", e);
        return undefined;
    }
}

/**
 * Checks authorization rule match for a given key string/array/object.
 * @private
 * @environment server
 */
function checkAuthorizationData(data, authorization, key, userId) {
    if (typeof authorization === "string") {
        return key === authorization ? true : undefined;
    }

    if (Array.isArray(authorization)) {
        return authorization.includes(key) ? true : undefined;
    }

    if (typeof authorization === "object" && authorization !== null) {
        if (typeof authorization[key] === "object" && authorization[key] !== null) {
            for (const queryKey of Object.keys(authorization[key])) {
                return applyFilter(data, authorization[key], queryKey, userId);
            }
        }

        // Safely evaluate flexible booleans ("false", "0", 0, "true", 1, true, false)
        const boolVal = parseBoolean(authorization[key]);
        if (boolVal !== undefined) return boolVal;
    }

    return undefined;
}

/**
 * Appends query conditions to request payload filter object.
 * Preserves original query in data.filter.original and wraps conditions safely in $and.
 * Replaces $userId token with active session or user ID.
 * @private
 * @environment server
 */
function applyFilter(data, authorization, authorizationKey, userId) {
    const keyParts = authorizationKey.split(".");
    const operator = keyParts.pop();
    let key = keyParts.join(".");

    const supportedOperators = [
        "$eq", "$ne", "$lt", "$lte", "$gt", "$gte", "$in", "$nin",
        "$or", "$and", "$not", "$nor", "$exists", "$type", "$mod",
        "$regex", "$text", "$where", "$all", "$elemMatch", "$size"
    ];

    if (supportedOperators.includes(operator)) {
        if (!data.filter) data.filter = { query: {} };
        if (!data.filter.query) data.filter.query = {};

        // Preserve client's original filter before applying security constraints
        if (!data.filter.original) {
            data.filter.original = JSON.parse(JSON.stringify(data.filter.query));
        }

        let value = typeof authorization === "string" ? authorization : authorization[authorizationKey];

        // Resolve $userId from the authenticated principal supplied by the caller.
        if (value === "$userId") {
            value = userId;
            // Prevent unauthenticated undefined tokens from matching undefined fields
            if (!value) return false;
            if (key === "_id" && documentSelector(value).uuid) key = "uuid";
        }

        const securityConstraint = { [key]: { [operator]: value } };

        // Wrap existing client query and security constraint together with top-level $and
        if (Object.keys(data.filter.query).length === 0) {
            data.filter.query = securityConstraint;
        } else if (Array.isArray(data.filter.query.$and)) {
            data.filter.query.$and.push(securityConstraint);
        } else {
            data.filter.query = {
                $and: [
                    data.filter.query,
                    securityConstraint
                ]
            };
        }

        return true;
    }
    return false;
}

/**
 * Restores original client filter.query from data.filter.original backup.
 * Internal helper automatically invoked at the start of check() on pass 2.
 *
 * @param {object} data - The request data object.
 * @returns {boolean} True if filter was restored, false otherwise.
 * @private
 * @environment server
 */
function restoreFilter(data) {
    if (data && data.filter && data.filter.original !== undefined) {
        data.filter.query = JSON.parse(JSON.stringify(data.filter.original));
        delete data.filter.original;
        return true;
    }
    return false;
}

/**
 * Parses raw $keys permission entries into inclusion or exclusion lists.
 * Prioritizes inclusions over exclusions.
 * @private
 * @environment server
 */
function parsePermissions(authorization) {
    const inclusion = [];
    const exclusion = [];

    function processPermission(entry) {
        if (typeof entry === "string") {
            inclusion.push(entry);
        } else if (typeof entry === "object" && entry !== null) {
            for (const [key, value] of Object.entries(entry)) {
                const boolVal = parseBoolean(value);
                if (boolVal === true) inclusion.push(key);
                else if (boolVal === false) exclusion.push(key);
            }
        }
    }

    const permissionEntries = Array.isArray(authorization)
        ? authorization
        : (authorization ? [authorization] : []);

    permissionEntries.forEach(processPermission);

    if (inclusion.length > 0) {
        return { inclusion, exclusion: null };
    } else if (exclusion.length > 0) {
        return { inclusion: null, exclusion };
    }

    return { inclusion: null, exclusion: null };
}

/**
 * Sanitizes object/array payloads according to inclusion/exclusion permission rules.
 * @private
 * @environment server
 */
function sanitizeData(data, inclusion, exclusion) {
    if (inclusion === null && exclusion === null) {
        return data;
    }

    if (Array.isArray(data)) {
        return data.map((item) => sanitizeData(item, inclusion, exclusion));
    }

    if (typeof data === "object" && data !== null) {
        let sanitized = {};

        if (inclusion) {
            for (let i = 0; i < inclusion.length; i++) {
                const inclusionData = generateDotNotation(data, inclusion[i]);
                sanitized = { ...sanitized, ...inclusionData };
            }
            return dotNotationToObject(sanitized);
        } else if (exclusion) {
            for (let i = 0; i < exclusion.length; i++) {
                const exclusionData = generateDotNotation(data, exclusion[i], true);
                sanitized = { ...sanitized, ...exclusionData };
            }
            return dotNotationToObject(sanitized, data);
        }
    }

    return data;
}

/**
 * Extracts dot-notation paths from target data without mutating keys parameter.
 * @private
 * @environment server
 */
function generateDotNotation(data, path, isExclusion = false) {
    if (typeof path !== "string") throw new Error("Path must be a string");

    const result = {};

    function processKeys(dataItem, keys, index, prefix) {
        if (dataItem === undefined) return;

        if (index >= keys.length) {
            result[prefix] = isExclusion ? undefined : dataItem;
            return;
        }

        let key = keys[index];
        const isArray = key.endsWith("[]");
        if (isArray) key = key.slice(0, -2);

        const currentPrefix = prefix ? `${prefix}.${key}` : key;
        const currentData = getValueFromObject(dataItem, key);

        if (isArray && Array.isArray(currentData)) {
            currentData.forEach((item, i) => {
                processKeys(item, keys, index + 1, `${currentPrefix}[${i}]`);
            });
        } else if (!isArray && currentData !== undefined) {
            processKeys(currentData, keys, index + 1, currentPrefix);
        }
    }

    if (data && path.trim()) {
        const keys = path.split(".");
        processKeys(data, keys, 0, "");
    }

    return result;
}

/**
 * Authorizes an external operation and returns its sanitized execution envelope.
 * Snapshots scope and operation targets before check(), which may mutate the input.
 * Uses this service's check method when called as authorize.request().
 *
 * @param {object} data - Server-scoped request envelope, including any API key.
 * @param {string} [userId] - Authenticated user identity supplied by the caller.
 * @returns {Promise<object>} Authorized envelope with the transport API key removed.
 * @throws {Error} AUTHORIZATION_DENIED when permission or scope validation fails.
 * @public
 * @environment server
 */
export async function request(data, userId) {
    const fields = ['organizationId', 'host', 'managedOrganization', 'execute', 'method', 'array'];
    const expected = Object.fromEntries(fields.map(field => [field, data[field]]));
    const permission = await (this?.check || check)(data, userId);
    const error = permission?.error;
    const failed = Array.isArray(error) ? error.length > 0 : Boolean(error);
    const authorized = permission === true ? data : permission?.authorized;
    if (!permission || failed || !authorized || typeof authorized !== 'object' || Array.isArray(authorized) ||
        fields.some(field => authorized[field] !== expected[field])) {
        throw Object.assign(new Error('Operation is not authorized.'), { code: 'AUTHORIZATION_DENIED' });
    }
    const result = { ...authorized };
    delete result.apikey;
    return result;
}

export default { init, check, request };

/**
 * A secure, real-time multi-tenant authorization framework and permission evaluation engine featuring hierarchical dot-notation routing, dynamic query filter injection, and deep payload field sanitization.
 *
 * @module authorize
 * @environment server
 */

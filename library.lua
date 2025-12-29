--! platoboost library

--! configuration
local service = 16304;  -- your service id, this is used to identify your service.
local secret = "aaff68f6-264d-489f-ad33-77544d49a704";  -- make sure to obfuscate this if you want to ensure security.
local useNonce = true;  -- use a nonce to prevent replay attacks and request tampering.

--! callbacks
local onMessage = function(message) 
    warn("[Platoboost]: " .. message)
end;

--! wait for game to load
repeat task.wait(1) until game:IsLoaded();

--! functions
local requestSending = false;
local fSetClipboard, fRequest, fStringChar, fToString, fStringSub, fOsTime, fMathRandom, fMathFloor, fGetHwid = setclipboard or toclipboard or writeclipboard or function(data) print("Clipboard data (copy manually): " .. data) end, 
    request or http_request or syn.request or http.request or function() 
        error("No HTTP request function found. Please use a supported executor.")
    end,
    string.char, 
    tostring, 
    string.sub, 
    os.time, 
    math.random, 
    math.floor, 
    gethwid or function() 
        local players = game:GetService("Players")
        local localPlayer = players.LocalPlayer
        return localPlayer and tostring(localPlayer.UserId) or "unknown"
    end

-- Missing encoding/decoding functions
local function lEncode(data)
    return game:GetService("HttpService"):JSONEncode(data)
end

local function lDecode(data)
    return game:GetService("HttpService"):JSONDecode(data)
end

local function lDigest(data)
    -- Simple hashing function (you might want to use a proper hash function)
    local hash = 0
    for i = 1, #data do
        hash = (hash * 31 + string.byte(data, i)) % 2^32
    end
    return tostring(hash)
end

local cachedLink, cachedTime = "", 0;

--! pick host
local host = "https://api.platoboost.com";
local hostResponse
local success, result = pcall(function()
    hostResponse = fRequest({
        Url = host .. "/public/connectivity",
        Method = "GET"
    })
end)

if not success or (hostResponse and (hostResponse.StatusCode ~= 200 and hostResponse.StatusCode ~= 429)) then
    host = "https://api.platoboost.net";
end

--!optimize 2
function cacheLink()
    if cachedTime + (10*60) < fOsTime() then
        local success, response = pcall(function()
            return fRequest({
                Url = host .. "/public/start",
                Method = "POST",
                Body = lEncode({
                    service = service,
                    identifier = lDigest(fGetHwid())
                }),
                Headers = {
                    ["Content-Type"] = "application/json"
                }
            })
        end)

        if not success then
            onMessage("Failed to make request: " .. tostring(response))
            return false, "Request failed"
        end

        if response.StatusCode == 200 then
            local decoded = lDecode(response.Body);

            if decoded.success == true then
                cachedLink = decoded.data.url;
                cachedTime = fOsTime();
                return true, cachedLink;
            else
                onMessage(decoded.message or "Unknown error");
                return false, decoded.message or "Unknown error";
            end
        elseif response.StatusCode == 429 then
            local msg = "you are being rate limited, please wait 20 seconds and try again.";
            onMessage(msg);
            return false, msg;
        end

        local msg = "Failed to cache link. Status: " .. tostring(response.StatusCode);
        onMessage(msg);
        return false, msg;
    else
        return true, cachedLink;
    end
end

cacheLink();

--!optimize 2
local generateNonce = function()
    local str = ""
    for _ = 1, 16 do
        str = str .. fStringChar(fMathFloor(fMathRandom() * (122 - 97 + 1)) + 97)
    end
    return str
end

--!optimize 1
for _ = 1, 5 do
    local oNonce = generateNonce();
    task.wait(0.2)
    if generateNonce() == oNonce then
        local msg = "platoboost nonce error.";
        onMessage(msg);
        error(msg);
    end
end

--!optimize 2
local copyLink = function()
    local success, link = cacheLink();
    
    if success then
        fSetClipboard(link);
        onMessage("Link copied to clipboard!")
    else
        onMessage("Failed to get link: " .. tostring(link))
    end
end

--!optimize 2
local redeemKey = function(key)
    local nonce = generateNonce();
    local endpoint = host .. "/public/redeem/" .. fToString(service);

    local body = {
        identifier = lDigest(fGetHwid()),
        key = key
    }

    if useNonce then
        body.nonce = nonce;
    end

    local success, response = pcall(function()
        return fRequest({
            Url = endpoint,
            Method = "POST",
            Body = lEncode(body),
            Headers = {
                ["Content-Type"] = "application/json"
            }
        })
    end)

    if not success then
        onMessage("Failed to make request: " .. tostring(response))
        return false
    end

    if response.StatusCode == 200 then
        local decoded = lDecode(response.Body);

        if decoded.success == true then
            if decoded.data.valid == true then
                if useNonce then
                    if decoded.data.hash == lDigest("true" .. "-" .. nonce .. "-" .. secret) then
                        return true;
                    else
                        onMessage("failed to verify integrity.");
                        return false;
                    end    
                else
                    return true;
                end
            else
                onMessage("key is invalid.");
                return false;
            end
        else
            if decoded.message and fStringSub(decoded.message, 1, 27) == "unique constraint violation" then
                onMessage("you already have an active key, please wait for it to expire before redeeming it.");
                return false;
            else
                onMessage(decoded.message or "Unknown error");
                return false;
            end
        end
    elseif response.StatusCode == 429 then
        onMessage("you are being rate limited, please wait 20 seconds and try again.");
        return false;
    else
        onMessage("server returned an invalid status code: " .. tostring(response.StatusCode));
        return false; 
    end
end

--!optimize 2
local verifyKey = function(key)
    if not key or key == "" then
        onMessage("Please enter a key");
        return false;
    end
    
    if requestSending == true then
        onMessage("a request is already being sent, please slow down.");
        return false;
    else
        requestSending = true;
    end

    local nonce = generateNonce();
    local endpoint = host .. "/public/whitelist/" .. fToString(service) .. "?identifier=" .. lDigest(fGetHwid()) .. "&key=" .. key;

    if useNonce then
        endpoint = endpoint .. "&nonce=" .. nonce;
    end

    local success, response = pcall(function()
        return fRequest({
            Url = endpoint,
            Method = "GET",
        })
    end)

    requestSending = false;

    if not success then
        onMessage("Failed to make request: " .. tostring(response))
        return false
    end

    if response.StatusCode == 200 then
        local decoded = lDecode(response.Body);

        if decoded.success == true then
            if decoded.data.valid == true then
                if useNonce then
                    if decoded.data.hash == lDigest("true" .. "-" .. nonce .. "-" .. secret) then
                        return true;
                    else
                        onMessage("failed to verify integrity.");
                        return false;
                    end
                else
                    return true;
                end
            else
                if fStringSub(key, 1, 4) == "KEY_" then
                    return redeemKey(key);
                else
                    onMessage("key is invalid.");
                    return false;
                end
            end
        else
            onMessage(decoded.message or "Unknown error");
            return false;
        end
    elseif response.StatusCode == 429 then
        onMessage("you are being rate limited, please wait 20 seconds and try again.");
        return false;
    else
        onMessage("server returned an invalid status code: " .. tostring(response.StatusCode));
        return false;
    end
end

--!optimize 2
local getFlag = function(name)
    if not name or name == "" then
        onMessage("Please provide a flag name");
        return nil;
    end
    
    local nonce = generateNonce();
    local endpoint = host .. "/public/flag/" .. fToString(service) .. "?name=" .. name;

    if useNonce then
        endpoint = endpoint .. "&nonce=" .. nonce;
    end

    local success, response = pcall(function()
        return fRequest({
            Url = endpoint,
            Method = "GET",
        })
    end)

    if not success then
        onMessage("Failed to make request: " .. tostring(response))
        return nil
    end

    if response.StatusCode == 200 then
        local decoded = lDecode(response.Body);

        if decoded.success == true then
            if useNonce then
                if decoded.data.hash == lDigest(fToString(decoded.data.value) .. "-" .. nonce .. "-" .. secret) then
                    return decoded.data.value;
                else
                    onMessage("failed to verify integrity.");
                    return nil;
                end
            else
                return decoded.data.value;
            end
        else
            onMessage(decoded.message or "Unknown error");
            return nil;
        end
    else
        onMessage("Failed to get flag. Status: " .. tostring(response.StatusCode));
        return nil;
    end
end

-- Return the functions for external use
return {
    copyLink = copyLink,
    verifyKey = verifyKey,
    getFlag = getFlag,
    onMessage = onMessage
}

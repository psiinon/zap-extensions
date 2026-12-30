/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.zaproxy.addon.mcp.tools;

import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.Session;
import org.zaproxy.addon.mcp.McpToolException;
import org.zaproxy.zap.model.Context;

/** Helpers for the contexts that the MCP tools create and reuse. */
final class McpContexts {

    private static final String REGEX_METACHARS = "\\.[]{}()*+?^$|";

    private static final Object LOCK = new Object();

    private McpContexts() {}

    /**
     * Returns the include regex for everything under the given URL, with any regex metacharacters
     * in the URL escaped.
     */
    static String urlPrefixRegex(String url) {
        StringBuilder sb = new StringBuilder(url.length() + 8);
        for (int i = 0; i < url.length(); i++) {
            char c = url.charAt(i);
            if (REGEX_METACHARS.indexOf(c) >= 0) {
                sb.append('\\');
            }
            sb.append(c);
        }
        return sb.append(".*").toString();
    }

    /**
     * Returns the context to use for a URL target: a context whose only include regex is the one
     * {@link #urlPrefixRegex(String)} gives for the URL, and which has no exclusions, otherwise a
     * new context with a name that is not already in use. Existing contexts are never changed or
     * deleted.
     */
    static Context getOrCreateUrlContext(Session session, String url) {
        String regex = urlPrefixRegex(url);
        synchronized (LOCK) {
            for (Context context : session.getContexts()) {
                if (List.of(regex).equals(context.getIncludeInContextRegexs())
                        && context.getExcludeFromContextRegexs().isEmpty()) {
                    return context;
                }
            }
            Context context = session.getNewContext(uniqueName(session, urlToContextName(url)));
            context.addIncludeInContextRegex(regex);
            session.saveContext(context);
            return context;
        }
    }

    /** Returns {@code base}, or {@code base-2}, {@code base-3}... if the name is in use. */
    static String uniqueName(Session session, String base) {
        String name = base;
        for (int i = 2; session.getContext(name) != null; i++) {
            name = base + "-" + i;
        }
        return name;
    }

    static String urlToContextName(String url) {
        String result = url.trim();
        String resultLc = result.toLowerCase(Locale.ROOT);
        if (resultLc.startsWith("https://")) {
            result = result.substring(8);
        } else if (resultLc.startsWith("http://")) {
            result = result.substring(7);
        }
        return result.isEmpty() ? url : result;
    }

    /**
     * Checks that each non-blank regex compiles.
     *
     * @param regexes the regexes to check
     * @param paramName the tool parameter the regexes came from, used in the error message
     * @throws McpToolException naming the first regex that does not compile, and why
     */
    static void validateRegexes(List<String> regexes, String paramName) throws McpToolException {
        for (String regex : regexes) {
            if (regex == null || regex.isBlank()) {
                continue;
            }
            try {
                Pattern.compile(regex.trim());
            } catch (PatternSyntaxException e) {
                throw new McpToolException(
                        Constant.messages.getString(
                                "mcp.tool.error.invalidregex",
                                paramName,
                                regex.trim(),
                                e.getDescription()));
            }
        }
    }
}

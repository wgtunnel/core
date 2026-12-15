package com.wgtunnel.parser

/**
 * Merges the entry's app list into the exit's, since multihop uses a single VPN app list.
 * - Entry excludes nothing: the exit's lists are used as is.
 * - Exit includes apps: the exit's included apps, minus those the entry excludes. If none remain,
 *   the result is [Result.NoAppsLeft].
 * - Otherwise: the exit's excluded apps plus the entry's.
 *
 * The entry's included apps are never used.
 */
object MultihopApps {

    sealed interface Result {
        data class Merged(val exit: Config) : Result

        data class NoAppsLeft(val included: List<String>) : Result
    }

    fun merge(exit: Config, entry: Config): Result {
        val exitIface = exit.`interface`
        val entryExcluded = entry.`interface`.allExcludedApps.toSet()
        if (entryExcluded.isEmpty()) return Result.Merged(exit)

        val exitIncluded = exitIface.allIncludedApps
        if (exitIncluded.isNotEmpty()) {
            val included = exitIncluded.filterNot { it in entryExcluded }
            // An empty include list means every app on Android
            if (included.isEmpty()) return Result.NoAppsLeft(exitIncluded)
            return Result.Merged(
                exit.copy(`interface` = exitIface.copy(includedApplications = included)),
            )
        }

        val excluded = (exitIface.allExcludedApps + entryExcluded).distinct()
        return Result.Merged(
            exit.copy(`interface` = exitIface.copy(excludedApplications = excluded)),
        )
    }
}

# Writes a release manifest (SHA256SUMS.txt) for libextupdate: one "<sha256>  <path>" line per file under DIR,
# paths relative to DIR with '/' separators (sub-folders included), sorted. Upload it as a release asset next to the
# zip (and / or the single files). Run as a script:
#     cmake -DDIR=<staged install folder> -DOUT=<dist>/SHA256SUMS.txt [-DEXCLUDE=<regex;...>] -P extupdate_manifest.cmake
# or include() it and call extupdate_manifest(<dir> <out> [EXCLUDE <regex>...]).
# Excluded by default: Python caches (__pycache__/, *.pyc), debug symbols (*.pdb), .extupdate/, and OUT itself.
# Every file under DIR is listed: the app's install folder must contain exactly these files after an update, so
# only stage what the release ships.

function(extupdate_manifest dir out)
    cmake_parse_arguments(M "" "" "EXCLUDE" ${ARGN})
    if(NOT IS_DIRECTORY "${dir}")
        message(FATAL_ERROR "extupdate_manifest: ${dir} is not a folder")
    endif()
    get_filename_component(dir "${dir}" ABSOLUTE)
    get_filename_component(out "${out}" ABSOLUTE)
    set(excludes "(^|/)__pycache__/" "\\.pyc$" "\\.pdb$" "(^|/)\\.extupdate(/|$)" ${M_EXCLUDE})
    file(GLOB_RECURSE files LIST_DIRECTORIES false RELATIVE "${dir}" "${dir}/*")
    list(SORT files)
    set(text "")
    set(count 0)
    foreach(f ${files})
        if("${dir}/${f}" STREQUAL "${out}")
            continue()
        endif()
        set(skip FALSE)
        foreach(re ${excludes})
            if(f MATCHES "${re}")
                set(skip TRUE)
                break()
            endif()
        endforeach()
        if(skip)
            continue()
        endif()
        if(f MATCHES "[\r\n]" OR f MATCHES "(^|/)\\.\\.?(/|$)")
            message(FATAL_ERROR "extupdate_manifest: unusable file name '${f}'")
        endif()
        file(SHA256 "${dir}/${f}" hash)
        string(APPEND text "${hash}  ${f}\n")
        math(EXPR count "${count} + 1")
    endforeach()
    if(count EQUAL 0)
        message(FATAL_ERROR "extupdate_manifest: no files under ${dir}")
    endif()
    # LF line endings (file(WRITE) writes CRLF on Windows); '@' survives @ONLY as @AT@.
    set(AT "@")
    string(REPLACE "@" "@AT@" text "${text}")
    file(CONFIGURE OUTPUT "${out}" CONTENT "${text}" @ONLY NEWLINE_STYLE UNIX)
    message(STATUS "extupdate_manifest: ${out} (${count} files)")
endfunction()

if(CMAKE_SCRIPT_MODE_FILE STREQUAL CMAKE_CURRENT_LIST_FILE)
    if(NOT DIR OR NOT OUT)
        message(FATAL_ERROR "usage: cmake -DDIR=<folder> -DOUT=<SHA256SUMS.txt> [-DEXCLUDE=<regex;...>] -P extupdate_manifest.cmake")
    endif()
    extupdate_manifest("${DIR}" "${OUT}" EXCLUDE ${EXCLUDE})
endif()

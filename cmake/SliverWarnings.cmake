# SliverWarnings.cmake - one warning policy for MSVC / GCC / Clang(+/clang-cl)

function(sliver_apply_warnings target)
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /permissive- /utf-8 /guard:cf-)
    # noise that adds no value for portable C
    target_compile_options(${target} PRIVATE /wd4100 /wd4189 /wd4204 /wd4221 /wd4200)
    # C4013 (undefined function; assuming extern returning int) is the MSVC spelling of an implicit declaration.
    # It is only a warning by default, so the same defect that GCC 14 rejects would slip past this compiler.
    target_compile_options(${target} PRIVATE /we4013)
  else()
    target_compile_options(${target} PRIVATE
      -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -Wmissing-prototypes)
    # Always errors, never warnings, regardless of the compiler's default. GCC 14 turned implicit function
    # declarations and incompatible pointer types into errors; a build that was clean on GCC 13 failed on GCC 14
    # (reported from the field: "implicit declaration of function 'http_session_send_inner'"). Making it an error
    # everywhere means the older compiler in CI catches what the operator's newer one would reject.
    target_compile_options(${target} PRIVATE
      -Werror=implicit-function-declaration -Werror=incompatible-pointer-types)
  endif()
endfunction()

# -Werror is opt-in per target: the library must be warning-free, while tests and the CLI
# entry still carry a few known-but-harmless warnings (unused debug helpers, gated code).
function(sliver_apply_werror target)
  if(IMPLANT_WERROR)
    if(MSVC)
      target_compile_options(${target} PRIVATE /WX)
    else()
      target_compile_options(${target} PRIVATE -Werror)
    endif()
  endif()
endfunction()

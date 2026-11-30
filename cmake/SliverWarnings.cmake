# SliverWarnings.cmake - one warning policy for MSVC / GCC / Clang(+/clang-cl)

function(sliver_apply_warnings target)
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /permissive- /utf-8)
    # noise that adds no value for portable C
    target_compile_options(${target} PRIVATE /wd4100 /wd4189 /wd4204 /wd4221 /wd4200)
  else()
    target_compile_options(${target} PRIVATE
      -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -Wmissing-prototypes)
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

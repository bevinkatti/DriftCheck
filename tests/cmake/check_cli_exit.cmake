if(NOT DEFINED EXE OR NOT DEFINED EXPECTED_CODE)
  message(FATAL_ERROR "EXE and EXPECTED_CODE must be provided.")
endif()

set(cmd "${EXE}")
if(DEFINED ARGS AND NOT "${ARGS}" STREQUAL "")
  list(APPEND cmd ${ARGS})
endif()

execute_process(
  COMMAND ${cmd}
  RESULT_VARIABLE actual_code
  OUTPUT_VARIABLE stdout_output
  ERROR_VARIABLE stderr_output)

if(NOT actual_code EQUAL EXPECTED_CODE)
  message(
    FATAL_ERROR
      "Expected exit code ${EXPECTED_CODE}, got ${actual_code}.\nSTDOUT:\n${stdout_output}\nSTDERR:\n${stderr_output}")
endif()

if(DEFINED EXPECTED_SUBSTRING AND NOT "${EXPECTED_SUBSTRING}" STREQUAL "")
  string(FIND "${stdout_output}" "${EXPECTED_SUBSTRING}" match_pos)
  if(match_pos EQUAL -1)
    message(
      FATAL_ERROR
        "Expected stdout to contain '${EXPECTED_SUBSTRING}'.\nActual STDOUT:\n${stdout_output}\nSTDERR:\n${stderr_output}")
  endif()
endif()

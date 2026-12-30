#!/bin/sh

# The version to verify is the latest GitHub release tag unless given as $1. The tag exists before
# the jars reach Maven Central, so the retries below wait for them to appear.
VERSION=${1:-$(gh release view --repo corretto/amazon-corretto-crypto-provider --json tagName --jq .tagName)}
if [ -z "${VERSION}" ]; then
    echo "Could not determine the release version"
    exit 1
fi
echo "Verifying ACCP ${VERSION}"

# Retry the build for 5 hours, every 10 seconds
NUMBER_OF_RETRIES=1800
DELAY_BETWEEN_RETRIES=10

for i in $(seq 1 ${NUMBER_OF_RETRIES})
do
    echo "Iteration ${i}"
    ./gradlew -PaccpVersion="${VERSION}" lib:test && ./gradlew -PaccpVersion="${VERSION}" -Pfips lib:test
    result=$?
    if [[ $result -eq 0 ]]
    then
        echo "Result successful"
        break
    else
        echo "Iteration ${i} unsuccessful"
        echo "Wait for ${DELAY_BETWEEN_RETRIES} seconds"
        sleep ${DELAY_BETWEEN_RETRIES}
    fi
done

if [[ $result -ne 0 ]]
then
  echo "All of the trials failed!!!"
  echo "Last status code: ${result}"
fi

exit $result
